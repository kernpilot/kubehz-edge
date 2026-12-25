package sidecar

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kernpilot/kubehz-edge/spaceingress/caddycfg"
	"github.com/kernpilot/kubehz-edge/spaceingress/routes"
)

// The keys of the certificate Secret kubehz-ingress-certs. The operator
// writes the Secret; one key per host is "<host>.pem" with the chain and
// the key.
const (
	ThumbprintKey      = "thumbprint"
	CertGenerationKey  = "generation"
	CertSuffix         = ".pem"
	secretVolumeData   = "..data"
	maxInputFileBytes  = 1 << 20
	maxSnapshotRetries = 5
)

// certificate is one usable certificate of the Secret.
type certificate struct {
	pem []byte
	// leafSum is the SHA-256 of the leaf in DER. The served-certificate
	// check compares it.
	leafSum   [32]byte
	serial    string
	notBefore time.Time
	notAfter  time.Time
}

// validAt reports whether t is in the validity period of c. The sidecar
// counts the end itself as outside, so the limit of a plan and the plan
// that follows it agree.
func (c certificate) validAt(t time.Time) bool {
	return !t.Before(c.notBefore) && t.Before(c.notAfter)
}

// inputs is one consistent read of the two mounted Secrets.
type inputs struct {
	thumbprint     string
	thumbprintErr  error
	certGeneration int64
	certs          map[string]certificate
	// badCerts are the hosts whose file is in the Secret but not usable.
	badCerts map[string]string
}

// resolveVolume returns the folder to read in the volume at dir. A Secret
// volume keeps each version of its keys in a generation folder and points
// the link "..data" at the current one. The kubelet swaps that link first
// and changes the public links of the keys after it, so the sidecar reads
// the generation folder, never the public links. A folder without the link
// (a test, or a volume that is not mounted) is read as it is.
func resolveVolume(dir string) (root string, linked bool, err error) {
	target, err := os.Readlink(filepath.Join(dir, secretVolumeData))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return dir, false, nil
	case err != nil:
		return "", false, errors.New("the link " + secretVolumeData + " of the volume cannot be read")
	}
	if !strings.HasPrefix(target, "..") || strings.ContainsRune(target, '/') || target == ".." {
		return "", false, errors.New("the link " + secretVolumeData + " of the volume does not point to a generation folder")
	}
	return filepath.Join(dir, target), true, nil
}

// readSnapshot calls read with the generation folder of the Secret volume
// at dir. The files of a generation folder do not change, but the kubelet
// removes the folder after a swap. So when the link changed during the
// read, the sidecar reads again.
func readSnapshot(dir string, read func(root string) error) error {
	for i := 0; i < maxSnapshotRetries; i++ {
		root, linked, err := resolveVolume(dir)
		if err != nil {
			return err
		}
		err = read(root)
		if !linked {
			return err
		}
		if after, _, aerr := resolveVolume(dir); aerr == nil && after == root {
			return err
		}
	}
	return fmt.Errorf("the volume changed during %d reads", maxSnapshotRetries)
}

// readSmall reads a regular file of at most maxInputFileBytes. It reads
// from the descriptor that it checked, and it does not follow a symbolic
// link.
func readSmall(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("the input is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxInputFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInputFileBytes {
		return nil, fmt.Errorf("the input has more than %d bytes", maxInputFileBytes)
	}
	return b, nil
}

// readRoutes reads the route document file.
func readRoutes(path string) ([]byte, error) {
	var raw []byte
	name := filepath.Base(path)
	err := readSnapshot(filepath.Dir(path), func(root string) error {
		b, err := readSmall(filepath.Join(root, name))
		raw = b
		return err
	})
	return raw, err
}

// readCerts reads the certificate Secret volume at dir. A missing
// directory gives no certificate and no thumbprint. A key that cannot be
// read is an error of the whole volume, also a "<host>.pem" file: that is
// a fault of the inputs, not of the certificate. A file that reads but is
// not a usable certificate goes to badCerts. The error messages name the
// key and the kind of fault, never a value of the Secret.
func readCerts(dir string) (*inputs, error) {
	var in *inputs
	err := readSnapshot(dir, func(root string) error {
		in = &inputs{certs: map[string]certificate{}, badCerts: map[string]string{}}
		entries, err := os.ReadDir(root)
		if errors.Is(err, os.ErrNotExist) {
			in.thumbprintErr = errors.New("the certificate Secret is not mounted")
			return nil
		}
		if err != nil {
			return err
		}
		in.thumbprintErr = errors.New("the certificate Secret has no thumbprint")
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, "..") {
				continue
			}
			path := filepath.Join(root, name)
			switch {
			case name == ThumbprintKey:
				b, err := readSmall(path)
				if err != nil {
					return fmt.Errorf("the key %s cannot be read: %w", ThumbprintKey, err)
				}
				in.thumbprint = strings.TrimSpace(string(b))
				in.thumbprintErr = nil
				if !caddycfg.ValidThumbprint(in.thumbprint) {
					in.thumbprintErr = errors.New("the thumbprint is not a base64url SHA-256 thumbprint")
					in.thumbprint = ""
				}
			case name == CertGenerationKey:
				b, err := readSmall(path)
				if err != nil {
					return fmt.Errorf("the key %s cannot be read: %w", CertGenerationKey, err)
				}
				g, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
				if err != nil || g < 0 {
					return fmt.Errorf("the key %s is not a number of 0 or more", CertGenerationKey)
				}
				in.certGeneration = g
			case strings.HasSuffix(name, CertSuffix):
				host := strings.TrimSuffix(name, CertSuffix)
				if _, preview := routes.PreviewNamespace(host); !preview && routes.CheckHost(host) != nil {
					continue
				}
				b, err := readSmall(path)
				if err != nil {
					return fmt.Errorf("the key %s cannot be read: %w", name, err)
				}
				c, err := parseCertificate(host, b)
				if err != nil {
					in.badCerts[host] = err.Error()
					continue
				}
				in.certs[host] = c
			}
		}
		return nil
	})
	return in, err
}

// parseCertificate checks one "<host>.pem" file: one or more CERTIFICATE
// blocks (the leaf first) and one private key that matches the leaf, and a
// leaf that names exactly host. The errors name the kind of fault only.
//
// The leaf must have host as its only DNS name, no IP, email or URI name,
// and no common name other than host. Caddy files a loaded certificate
// under each of these names, its common name too, and for two
// certificates with one name it does not say which one a handshake gets.
// With one name per certificate, and one file per host, no two
// certificates share a name, so a handshake for host gets the certificate
// of its own file. The plan checks the validity period
// (Sidecar.plan): a certificate outside it is not usable, as a missing one.
func parseCertificate(host string, b []byte) (certificate, error) {
	var certPEM, keyPEM []byte
	keys := 0
	rest := b
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		switch {
		case blk.Type == "CERTIFICATE":
			certPEM = append(certPEM, pem.EncodeToMemory(blk)...)
		case blk.Type == "PRIVATE KEY" || strings.HasSuffix(blk.Type, " PRIVATE KEY"):
			keys++
			keyPEM = pem.EncodeToMemory(blk)
		default:
			return certificate{}, errors.New("the file has a PEM block of another type")
		}
	}
	if len(bytesTrim(rest)) != 0 {
		return certificate{}, errors.New("the file has data that is not PEM")
	}
	if certPEM == nil || keys != 1 {
		return certificate{}, errors.New("the file does not have certificates and exactly one private key")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return certificate{}, errors.New("the key does not match the certificate, or a block cannot be read")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return certificate{}, errors.New("the leaf certificate cannot be read")
	}
	if len(leaf.DNSNames) != 1 || strings.ToLower(leaf.DNSNames[0]) != host {
		return certificate{}, errors.New("the certificate does not name exactly the host")
	}
	if len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.URIs) != 0 {
		return certificate{}, errors.New("the certificate has a name that is not a DNS name")
	}
	if cn := leaf.Subject.CommonName; cn != "" && strings.ToLower(cn) != host {
		return certificate{}, errors.New("the common name of the certificate is not the host")
	}
	return certificate{
		pem:       append(certPEM, keyPEM...),
		leafSum:   sha256.Sum256(leaf.Raw),
		serial:    leaf.SerialNumber.String(),
		notBefore: leaf.NotBefore,
		notAfter:  leaf.NotAfter,
	}, nil
}

// inputSignature is a key of the input folders that changes when an input
// changes. It reads no file content: for a Secret volume it is the target
// of the "..data" link, and for another folder the name, size, mode and
// modification time of each entry.
func inputSignature(dirs ...string) string {
	h := sha256.New()
	for _, dir := range dirs {
		fmt.Fprintf(h, "folder %q\n", dir)
		if target, err := os.Readlink(filepath.Join(dir, secretVolumeData)); err == nil {
			fmt.Fprintf(h, "link %q\n", target)
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			fmt.Fprintf(h, "unreadable %t\n", errors.Is(err, os.ErrNotExist))
			continue
		}
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				fmt.Fprintf(h, "entry %q gone\n", e.Name())
				continue
			}
			fmt.Fprintf(h, "entry %q %d %v %d\n", e.Name(), info.Size(), info.Mode(), info.ModTime().UnixNano())
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func bytesTrim(b []byte) []byte { return bytes.TrimSpace(b) }
