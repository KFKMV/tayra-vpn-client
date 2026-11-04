package winsvc

import (
	"fmt"
	"strings"

	"github.com/kfkmv/android-vpn-client/core/releaselist"
)

// Подпись сборки (docs/08-windows-architecture.md, «Подпись»): режим — явный переключатель сборки, а не догадка по
// файлу. CI ставит SigningMode=signed (-ldflags -X …/winsvc.SigningMode=signed) только когда секреты eSigner есть и
// шаг подписи подписал Tayra.exe, tayra-service.exe и установщик; иначе — unsigned (значение по умолчанию: сборка без
// OV-сертификата, решение владельца 03.11.2026). Режим — первой строкой журнала о подписи при каждом запуске.
//
//   - unsigned: издатель Tayra.exe не проверяется (только путь образа в Program Files, ACL папки), строка журнала
//     «unsigned build: publisher not checked»; установщик обновления — размер и SHA-256 из подписанного ed25519 списка,
//     Authenticode — только если выпуск в списке подписан (authenticode: signed): тогда WinVerifyTrust и сертификат из
//     списка;
//   - signed: при запуске служба проверяет свою подпись (WinVerifyTrust) и запоминает издателя (subject сертификата);
//     клиент канала принимается, только если Tayra.exe подписан тем же издателем; установщик — только подписанный тем же
//     издателем сертификатом, чей SHA-256 указан в списке. Своя подпись не проверилась — клиенты и обновления
//     отвергаются (закрыто, а не открыто), причина — в журнале и в журнале событий Windows.
//
// Значение не из этих двух — так же, как signed (проверки включены), со строкой ошибки: опечатка в CI не должна
// выключать проверки.
var SigningMode = SigningUnsigned

// Режимы подписи сборки.
const (
	SigningUnsigned = "unsigned"
	SigningSigned   = "signed"
)

// Signer — издатель подписи файла: subject сертификата подписи (строка crypto/x509) и SHA-256 сертификата (DER, hex).
type Signer struct {
	Subject    string
	CertSHA256 string
}

// SignatureVerifier — проверка подписи Authenticode файла (WinVerifyTrust; authenticode_windows.go). В тестах — подделка.
type SignatureVerifier func(path string) (Signer, error)

// Signing — режим подписи этой службы: проверки клиента и установщика.
type Signing struct {
	// Signed — сборка подписана (SigningMode=signed или неизвестное значение).
	Signed bool
	// Own — свой издатель (подпись tayra-service.exe); OwnErr — своя подпись не проверилась (только Signed).
	Own    Signer
	OwnErr error
	verify SignatureVerifier
	line   string
}

// NewSigning — режим mode (SigningMode) для службы exe: в подписанном режиме своя подпись проверяется сразу.
func NewSigning(mode, exe string, verify SignatureVerifier) Signing {
	s := Signing{verify: verify}
	switch mode {
	case SigningUnsigned:
		// Подписи ещё нет (OV-сертификат ТОО «Tayra Digital» не выпущен): издатель клиента не проверяется, и это
		// написано в журнале при каждом запуске.
		s.line = "unsigned build: publisher not checked; installer: size and sha256 from the signed version list, authenticode " +
			"only for a signed release"
		return s
	case SigningSigned:
		s.line = "signed build: the publisher of Tayra.exe and of the update installer must be the publisher of this service"
	default:
		s.line = fmt.Sprintf("signing mode %q of this build is unknown (expected %s or %s): the checks of a signed build are on",
			mode, SigningUnsigned, SigningSigned)
	}
	s.Signed = true
	s.Own, s.OwnErr = verify(exe)
	if s.OwnErr != nil {
		s.OwnErr = fmt.Errorf("the signature of the service itself is not verified, clients and updates are refused: %w", s.OwnErr)
	} else {
		s.line += fmt.Sprintf("; publisher %q, certificate sha256 %s", s.Own.Subject, s.Own.CertSHA256)
	}
	return s
}

// LogLine — режим подписи для журнала при запуске.
func (s Signing) LogLine() string { return s.line }

// AuthenticodeMode — для UpdateState: "required" (подписанная сборка) или "if_signed".
func (s Signing) AuthenticodeMode() string {
	if s.Signed {
		return "required"
	}
	return "if_signed"
}

// ClientCheck — проверка издателя образа клиента для ClientPolicy: nil в неподписанной сборке (проверки нет — строка
// журнала выше).
func (s Signing) ClientCheck() func(image string) error {
	if !s.Signed {
		return nil
	}
	return func(image string) error {
		if s.OwnErr != nil {
			return s.OwnErr
		}
		got, err := s.verify(image)
		if err != nil {
			return fmt.Errorf("client signature: %w", err)
		}
		if got.Subject != s.Own.Subject {
			return fmt.Errorf("client is signed by %q, not by the publisher of the service", got.Subject)
		}
		return nil
	}
}

// InstallerCheck — проверка подписи установщика обновления для выпуска e (Updater): подписанная сборка — только
// подписанный выпуск, WinVerifyTrust, сертификат из списка и свой издатель; неподписанная — подписанный выпуск
// проверяется по WinVerifyTrust и сертификату из списка, неподписанный — проверки нет (nil; строка журнала Updater).
func (s Signing) InstallerCheck() AuthenticodeCheck {
	return func(path string, e releaselist.Entry) error {
		if !s.Signed && e.Authenticode == releaselist.AuthenticodeUnsigned {
			return nil
		}
		if s.Signed && s.OwnErr != nil {
			return &Error{Code: CodeUpdateSignatureInvalid, Message: s.OwnErr.Error()}
		}
		if e.Authenticode != releaselist.AuthenticodeSigned {
			return errorf(CodeUpdateSignatureInvalid, "this build is signed and installs only a signed release, the list says %s",
				e.Authenticode)
		}
		got, err := s.verify(path)
		if err != nil {
			return errorf(CodeUpdateSignatureInvalid, "installer signature: %v", err)
		}
		if !strings.EqualFold(got.CertSHA256, e.SigningCertSHA256) {
			return errorf(CodeUpdateSignatureInvalid, "the installer is signed with certificate %s, the list has %s", got.CertSHA256,
				e.SigningCertSHA256)
		}
		if s.Signed && got.Subject != s.Own.Subject {
			return errorf(CodeUpdateSignatureInvalid, "the installer is signed by %q, not by the publisher of the service", got.Subject)
		}
		return nil
	}
}
