package ocsp

import (
	"bytes"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"golang.org/x/crypto/ocsp"
)

func GetOCSPForFile(path string) ([]byte, error) {
	return filesystem.ReadFile(path)
}

func CheckOCSPFileIsNotExist(path string) bool {
	_, err := os.Stat(path)
	if err != nil {
		return os.IsNotExist(err)
	}
	return false
}

func GetOCSPStapling(cert [][]byte, path string) ([]byte, error) {
	ocspData, err := GetOCSPForFile(path)
	if err != nil {
		ocspData, err = GetOCSPForCert(cert)
		if err != nil {
			return nil, err
		}
		if !CheckOCSPFileIsNotExist(path) {
			err = os.Remove(path)
			if err != nil {
				return nil, err
			}
		}
		newFile, err := os.Create(path)
		if err != nil {
			return nil, err
		}
		newFile.Write(ocspData)
		defer newFile.Close()
	}
	return ocspData, nil
}

// Bound both issuer and responder requests, including reading their bodies.
var httpClient = &http.Client{Timeout: 10 * time.Second}

func readResponse(resp *http.Response, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("unexpected HTTP status ", resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func GetOCSPForCert(chain [][]byte) ([]byte, error) {
	if len(chain) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	if len(leaf.OCSPServer) == 0 {
		return nil, errors.New("no OCSP server specified in cert")
	}
	var issuerDER []byte
	if len(chain) > 1 {
		issuerDER = chain[1]
	} else {
		if len(leaf.IssuingCertificateURL) == 0 {
			return nil, errors.New("no issuing certificate URL")
		}
		issuerDER, err = readResponse(httpClient.Get(leaf.IssuingCertificateURL[0]))
		if err != nil {
			return nil, err
		}
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return nil, err
	}
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		return nil, err
	}
	request, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		return nil, err
	}
	response, err := readResponse(httpClient.Post(leaf.OCSPServer[0], "application/ocsp-request", bytes.NewReader(request)))
	if err != nil {
		return nil, err
	}
	if _, err := ocsp.ParseResponseForCert(response, leaf, issuer); err != nil {
		return nil, err
	}
	return response, nil
}
