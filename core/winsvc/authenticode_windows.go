//go:build windows

package winsvc

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// VerifyAuthenticode — подпись Authenticode файла path (signing.go): WinVerifyTrust (WINTRUST_ACTION_GENERIC_VERIFY_V2 —
// подпись цела и цепочка доверена Windows), затем сертификат подписавшего из PKCS#7 файла (CryptQueryObject,
// CMSG_SIGNER_INFO_PARAM, CertFindCertificateInStore): subject и SHA-256 DER.
//
// Отзыв сертификата не проверяется (WTD_REVOKE_NONE): у службы при закрытом kill switch и без сети его не проверить, а
// отказ по недоступному списку отзыва оставил бы клиента без интерфейса; сертификат установщика и так закреплён
// SHA-256 из подписанного ed25519 списка версий, клиент — издателем самой службы. Это сказано в журнале (LogLine
// режима подписи) и в docs/08, «Подпись».
func VerifyAuthenticode(path string) (Signer, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Signer{}, err
	}
	file := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(file),
	}
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	cerr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	if verr != nil {
		return Signer{}, fmt.Errorf("WinVerifyTrust: %w", verr)
	}
	if cerr != nil {
		return Signer{}, fmt.Errorf("WinVerifyTrust close: %w", cerr)
	}
	der, err := signerCertificate(p)
	if err != nil {
		return Signer{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Signer{}, fmt.Errorf("signer certificate: %w", err)
	}
	sum := sha256.Sum256(der)
	return Signer{Subject: cert.Subject.String(), CertSHA256: hex.EncodeToString(sum[:])}, nil
}

var (
	modcrypt32           = windows.NewLazySystemDLL("crypt32.dll")
	procCryptMsgGetParam = modcrypt32.NewProc("CryptMsgGetParam")
	procCryptMsgClose    = modcrypt32.NewProc("CryptMsgClose")
)

// cmsgSignerInfoParam — CMSG_SIGNER_INFO_PARAM (wincrypt.h).
const cmsgSignerInfoParam = 6

// cmsgSignerInfo — начало CMSG_SIGNER_INFO (wincrypt.h): нужны только издатель и серийный номер сертификата.
type cmsgSignerInfo struct {
	Version      uint32
	Issuer       windows.CertNameBlob
	SerialNumber windows.CryptIntegerBlob
}

// signerCertificate — DER сертификата подписавшего файл (первый подписант PKCS#7).
func signerCertificate(path *uint16) ([]byte, error) {
	var enc, content, format uint32
	var store, msg windows.Handle
	err := windows.CryptQueryObject(windows.CERT_QUERY_OBJECT_FILE, unsafe.Pointer(path),
		windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, windows.CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc, &content, &format,
		&store, &msg, nil)
	if err != nil {
		return nil, fmt.Errorf("CryptQueryObject: %w", err)
	}
	defer windows.CertCloseStore(store, 0)     //nolint:errcheck // хранилище только читалось; ошибка закрытия ничего не меняет
	defer procCryptMsgClose.Call(uintptr(msg)) //nolint:errcheck // сообщение только читалось; ошибка закрытия ничего не меняет
	var size uint32
	if r, _, e := procCryptMsgGetParam.Call(uintptr(msg), cmsgSignerInfoParam, 0, 0, uintptr(unsafe.Pointer(&size))); r == 0 {
		return nil, fmt.Errorf("CryptMsgGetParam size: %w", e)
	}
	if size < uint32(unsafe.Sizeof(cmsgSignerInfo{})) {
		return nil, errors.New("CryptMsgGetParam: signer info is too short")
	}
	buf := make([]byte, size)
	if r, _, e := procCryptMsgGetParam.Call(uintptr(msg), cmsgSignerInfoParam, 0, uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size))); r == 0 {
		return nil, fmt.Errorf("CryptMsgGetParam: %w", e)
	}
	si := (*cmsgSignerInfo)(unsafe.Pointer(&buf[0]))
	info := windows.CertInfo{Issuer: si.Issuer, SerialNumber: si.SerialNumber}
	cert, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, 0,
		windows.CERT_FIND_SUBJECT_CERT, unsafe.Pointer(&info), nil)
	if err != nil {
		return nil, fmt.Errorf("signer certificate not in the signature: %w", err)
	}
	defer windows.CertFreeCertificateContext(cert) //nolint:errcheck // контекст только читался; ошибка освобождения ничего не меняет
	der := make([]byte, cert.Length)
	copy(der, unsafe.Slice(cert.EncodedCert, cert.Length))
	return der, nil
}
