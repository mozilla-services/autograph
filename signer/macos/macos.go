package macos

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"

	"github.com/mozilla-services/autograph/signer"
	log "github.com/sirupsen/logrus"
)

const (
	Type = "macos"
)

type MacOsSigner struct {
	signer.Configuration
	rCodeSign url.URL
}

func New(conf signer.Configuration, rCodeSign *url.URL) (s *MacOsSigner, err error) {
	s = new(MacOsSigner)
	if conf.Type != Type {
		return nil, fmt.Errorf("signer/macos: invalid type %q, must be %q", conf.Type, Type)
	}

	if rCodeSign == nil {
		return nil, fmt.Errorf("signer/macos: No rCodeSign endpoint provided, unable to create macos signer %s", conf.ID)
	}

	s.ID = conf.ID
	s.Type = conf.Type
	s.PrivateKey = conf.PrivateKey
	s.SigFlag = conf.SigFlag
	s.rCodeSign = *rCodeSign

	return
}

// Config returns the configuration of the current signer
func (s *MacOsSigner) Config() signer.Configuration {
	return signer.Configuration{
		ID:         s.ID,
		Type:       s.Type,
		PrivateKey: s.PrivateKey,
		SigFlag:    s.SigFlag,
	}
}

type Options struct {
}

func (s *MacOsSigner) GetDefaultOptions() interface{} {
	return Options{}
}

func (s *MacOsSigner) GetTestFile() []byte {
	file, err := os.ReadFile("./src/autograph/tools/autograph-client/macos_test_files/installer.pkg")
	if err != nil {
		log.Errorf("signer/macos: Failed to load test file in GetTestFile")
		return nil
	}
	return file
}

func (s *MacOsSigner) SignFile(file []byte, options interface{}) (signer.SignedFile, error) {
	buff := &bytes.Buffer{}
	mpw := multipart.NewWriter(buff)

	// write the uploaded file
	fw, err := mpw.CreateFormFile("file", "macospkg")
	if err != nil {
		return nil, fmt.Errorf("signer/macos: failed to create file writer: %w", err)
	}
	_, err = fw.Write(file)
	if err != nil {
		return nil, fmt.Errorf("signer/macos: failed to write to file writer: %w", err)
	}

	// write the pem encoded private key + cert value
	pw, err := mpw.CreateFormFile("pem", "file.pem")
	if err != nil {
		return nil, fmt.Errorf("signer/macos: failed to create pem writer: %w", err)
	}
	_, err = pw.Write([]byte(s.PrivateKey))
	if err != nil {
		return nil, fmt.Errorf("signer/macos: failed to write to pem writer: %w", err)
	}

	// if sigFlag is provided, set that property on the form
	if s.SigFlag != "" {
		sw, err := mpw.CreateFormField("sig_flag")
		if err != nil {
			return nil, fmt.Errorf("signer/macos: failed to create sig_flag writer: %w", err)
		}
		_, err = sw.Write([]byte(s.SigFlag))
		if err != nil {
			return nil, fmt.Errorf("signer/macos: failed to write to sig_flag writer: %w", err)
		}
	}

	err = mpw.Close()
	if err != nil {
		return nil, fmt.Errorf("signer/macos: failed to close multipart form writer: %w", err)
	}

	// forward the signed file to rcodesign sandbox container
	client := &http.Client{}
	req, err := http.NewRequest("POST", s.rCodeSign.String(), buff)
	log.Warnf("###### ALEX FOO 1 ###### - %s", s.rCodeSign.String())
	if err != nil {
		return nil, fmt.Errorf("signer/macos: failed to create http request: %w", err)
	}

	req.Header.Add("Content-Type", mpw.FormDataContentType())

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("signer/macos: failed to sign payload: %w", err)
	}

	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("signer/macos: failed to read response: %w", err)
	}

	return body, nil
}
