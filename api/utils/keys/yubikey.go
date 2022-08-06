/*
Copyright 2022 Gravitational, Inc.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
    http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-piv/piv-go/piv"
	"github.com/gravitational/trace"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// GenerateYubikeyPrivateKey connects to the yubikey with the given serial number
// and generates a new private key on the given PIV slot with the given policies.
func GenerateYubikeyPrivateKey(serialNumber string, slot piv.Slot, pinPolicy piv.PINPolicy, touchPolicy piv.TouchPolicy) (*YubikeyPrivateKey, error) {
	y, err := getYubikeySlot(serialNumber, slot)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	yk, err := y.openPIV()
	if err != nil {
		return nil, trace.Wrap(err)
	}
	defer yk.Close()

	// TODO (Joerger): slot key is already set, do we want to overwrite? prompt user?
	// if _, err := yk.Attest(slot); err == nil {
	// 	// slot in use
	// }

	// TODO (Joerger): get mgm key from PIN protected metadata, or prompt user
	managementKey := piv.DefaultManagementKey

	fmt.Println("generating yubikey private key")
	pub, err := yk.GenerateKey(managementKey, y.slot, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   pinPolicy,
		TouchPolicy: touchPolicy,
	})
	if err != nil {
		return nil, trace.Wrap(err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	return &YubikeyPrivateKey{
		yubikeySlot: y,
		pub:         pub,
		sshPub:      sshPub,
		pinPolicy:   pinPolicy,
		touchPolicy: touchPolicy,
	}, nil
}

// GetYubikeyPrivateKey connects to the yubikey with the given serial number
// and retrieves an existing private key fro the given PIV slot.
func GetYubikeyPrivateKey(serialNumber string, slot piv.Slot) (*YubikeyPrivateKey, error) {
	y, err := getYubikeySlot(serialNumber, slot)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	yk, err := y.openPIV()
	if err != nil {
		return nil, trace.Wrap(err)
	}
	defer yk.Close()

	slotCert, err := yk.Attest(y.slot)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	attestationCert, err := yk.AttestationCertificate()
	if err != nil {
		return nil, trace.Wrap(err)
	}

	attestation, err := piv.Verify(attestationCert, slotCert)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	sshPub, err := ssh.NewPublicKey(slotCert.PublicKey)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	return &YubikeyPrivateKey{
		yubikeySlot: y,
		pivSlot:     y.slot,
		pub:         slotCert.PublicKey,
		sshPub:      sshPub,
		pinPolicy:   attestation.PINPolicy,
		touchPolicy: attestation.TouchPolicy,
	}, nil
}

// ParseYubikeyPrivateKey returns a new YubikeyPrivateKey from an PEM encoded private key data.
func ParseYubikeyPrivateKey(priv []byte) (*YubikeyPrivateKey, error) {
	data := strings.Split(string(priv), "+")
	if len(data) != 2 {
		return nil, trace.BadParameter("")
	}

	serialNumber := data[0]
	pivSlot, err := ParsePIVSlot(data[1])
	if err != nil {
		return nil, trace.Wrap(err)
	}

	return GetYubikeyPrivateKey(serialNumber, pivSlot)
}

type YubikeyPrivateKey struct {
	*yubikeySlot
	pivSlot     piv.Slot
	pub         crypto.PublicKey
	sshPub      ssh.PublicKey
	pinPolicy   piv.PINPolicy
	touchPolicy piv.TouchPolicy
}

// Public returns the public key corresponding to this private key.
func (y *YubikeyPrivateKey) Public() crypto.PublicKey {
	return y.pub
}

// Sign implements crypto.Signer.
func (y *YubikeyPrivateKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	yk, err := y.openPIV()
	if err != nil {
		return nil, trace.Wrap(err)
	}
	defer yk.Close()

	// TODO (Joerger): prompt user for PIN
	auth := piv.KeyAuth{PIN: piv.DefaultPIN}
	privateKey, err := yk.PrivateKey(y.pivSlot, y.pub, auth)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	switch y.touchPolicy {
	case piv.TouchPolicyAlways:
		fmt.Fprintln(os.Stderr, "Touch your PIV device")
	case piv.TouchPolicyCached:
		// Wait a split second before prompting the user for touch. If the user's touch
		// is cached, then the Sign will complete before we prompt the user.
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
		defer cancel()

		go func() {
			<-ctx.Done()
			if ctx.Err() == context.DeadlineExceeded {
				fmt.Fprintln(os.Stderr, "Touch your PIV device")
			}
		}()
	}

	return privateKey.(crypto.Signer).Sign(rand, digest, opts)
}

// Equal returns whether the given private key is equal to this one.
func (y *YubikeyPrivateKey) Equal(x crypto.PrivateKey) bool {
	switch other := x.(type) {
	case *YubikeyPrivateKey:
		return bytes.Equal(y.PrivateKeyDataPEM(), other.PrivateKeyDataPEM())
	default:
		return false
	}
}

// PrivateKeyDataPEM returns PEM encoded data about this yubikey private key.
func (y *YubikeyPrivateKey) PrivateKeyDataPEM() []byte {
	data := fmt.Sprintf("%s+%s", y.serialNumber, y.slot.String())
	return pem.EncodeToMemory(&pem.Block{
		Type:    pivYubikeyPrivateKeyType,
		Headers: nil,
		Bytes:   []byte(data),
	})
}

// SSHPublicKey returns the ssh.PublicKey representiation of the public key.
func (y *YubikeyPrivateKey) SSHPublicKey() ssh.PublicKey {
	return y.sshPub
}

// TLSCertificate parses the given TLS certificate paired with the private key
// to rerturn a tls.Certificate, ready to be used in a TLS handshake.
func (y *YubikeyPrivateKey) TLSCertificate(cert []byte) (tls.Certificate, error) {
	certPEMBlock, _ := pem.Decode(cert)
	return tls.Certificate{
		Certificate: [][]byte{certPEMBlock.Bytes},
		PrivateKey:  y,
	}, nil
}

// AsAgentKeys returns an empty list, because x/crypto/ssh/agent does not support
// adding token agent keys currently.
func (y *YubikeyPrivateKey) AsAgentKeys(cert *ssh.Certificate) []agent.AddedKey {
	return []agent.AddedKey{}
}

// yubikey is a specific yubikey device.
type yubikey struct {
	// card is a reader name used to find and connect to this yubikey.
	card string
	// serialNumber is the yubikey's 8 digit serial number.
	serialNumber string
}

func (y yubikey) openPIV() (yk *piv.YubiKey, err error) {
	return openYubikeyPIV(y.card)
}

// yubikeySlot is a specific PIV slot on a yubikey
type yubikeySlot struct {
	yubikey
	// slot is a specific PIV slot.
	slot piv.Slot
}

func getYubikeySlot(serialNumber string, slot piv.Slot) (*yubikeySlot, error) {
	yubikeys, err := findYubikeys()
	if err != nil {
		return nil, trace.Wrap(err)
	}

	if len(yubikeys) == 0 {
		return nil, trace.NotFound("no yubikey devices found")
	}

	if serialNumber == "" {
		return &yubikeySlot{
			yubikey: yubikeys[0],
			slot:    slot,
		}, nil
	}

	for _, yk := range yubikeys {
		if yk.serialNumber == serialNumber {
			return &yubikeySlot{
				yubikey: yk,
				slot:    slot,
			}, nil
		}
	}

	return nil, trace.NotFound("no yubikey devices found with serial number %q", serialNumber)
}

func (y yubikeySlot) IsOpen() (bool, error) {
	// TODO: check if slot is in use by a tsh login session
	return false, nil
}

func findYubikeys() ([]yubikey, error) {
	cards, err := piv.Cards()
	if err != nil {
		return nil, trace.Wrap(err)
	}

	var yubikeys []yubikey
	for _, card := range cards {
		if strings.Contains(strings.ToLower(card), PIVCardTypeYubikey) {
			serialNumber, err := getSerialNumber(card)
			if err != nil {
				return nil, trace.Wrap(err)
			}
			yubikeys = append(yubikeys, yubikey{
				card:         card,
				serialNumber: serialNumber,
			})
		}
	}

	return yubikeys, nil
}

func getSerialNumber(card string) (string, error) {
	yk, err := openYubikeyPIV(card)
	if err != nil {
		return "", trace.Wrap(err)
	}
	defer yk.Close()

	serialNumber, err := yk.Serial()
	if err != nil {
		return "", trace.Wrap(err)
	}

	return strconv.FormatUint(uint64(serialNumber), 10), nil
}

func openYubikeyPIV(card string) (yk *piv.YubiKey, err error) {
	fmt.Println("opening yubikey")
	// TODO use proper retry logic
	isRetryError := func(err error) bool {
		retryError := "connecting to smart card: the smart card cannot be accessed because of other connections outstanding"
		return strings.Contains(err.Error(), retryError)
	}

	var maxRetries int = 100
	for i := 0; i < maxRetries; i++ {
		yk, err = piv.Open(card)
		if err == nil {
			fmt.Println("success")
			return yk, nil
		}

		if !isRetryError(err) {
			return nil, trace.Wrap(err)
		}

		fmt.Println("retrying")
		time.Sleep(time.Millisecond * 10)
	}

	return nil, trace.Wrap(err)
}
