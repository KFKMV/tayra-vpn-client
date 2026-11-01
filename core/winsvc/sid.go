package winsvc

import (
	"crypto/sha1" // так Windows выводит SID службы (S-1-5-80-…); это не защита данных
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// ServiceSID — SID службы NT SERVICE\<name> (S-1-5-80-…): SHA-1 от имени службы в верхнем регистре в UTF-16LE, пять
// 32-битных частей. Так его выводит Windows (SERVICE_SID_TYPE_UNRESTRICTED), и он известен до установки службы — ACL
// папки данных можно выдать ему, не спрашивая SCM. Сверка — TestServiceSID (вектор TrustedInstaller).
func ServiceSID(name string) string {
	u := utf16.Encode([]rune(strings.ToUpper(name)))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	sum := sha1.Sum(b)
	parts := make([]string, 5)
	for i := range parts {
		parts[i] = fmt.Sprint(binary.LittleEndian.Uint32(sum[4*i:]))
	}
	return "S-1-5-80-" + strings.Join(parts, "-")
}

// PipeSDDL — ACL обоих каналов:
//   - Network (NU) — запрет первым ACE: подключения по сети отклоняет и PIPE_REJECT_REMOTE_CLIENTS, это второй замок;
//   - SYSTEM (SY) и администраторы (BA) — полный доступ;
//   - Interactive Users (IU) — чтение и запись данных 0x12019b = FILE_GENERIC_READ | FILE_GENERIC_WRITE без
//     FILE_APPEND_DATA: для канала это право FILE_CREATE_PIPE_INSTANCE, с ним пользователь создал бы свой экземпляр
//     канала с тем же именем и выдал бы себя за службу. Поэтому клиент открывает канал с GENERIC_READ |
//     FILE_WRITE_DATA, а не GENERIC_WRITE.
//
// Права — сразу конкретные (FA = FILE_ALL_ACCESS), а не общие GA: так ACL канала в системе ровно такой, как здесь
// (TestPipeACL). Владельца в SDDL нет: им становится учётная запись процесса (SYSTEM у службы). DACL защищённый (P) —
// без наследования.
const PipeSDDL = "D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)"

// DataDirSDDL — ACL папки данных службы C:\ProgramData\Tayra: SYSTEM и SID службы — полный доступ, администраторы —
// чтение; папки и файлы внутри наследуют (OICI). Обычный пользователь не читает и не пишет ничего. Защищённый DACL (P):
// разрешения ProgramData (Users могут создавать) не наследуются.
func DataDirSDDL(serviceSID string) string {
	return "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + serviceSID + ")(A;OICI;FR;;;BA)"
}

// ConsoleDataDirSDDL — ACL папки данных режима --console (отладка в терминале под учётной записью разработчика):
// SYSTEM и сам пользователь — полный доступ, больше никто.
func ConsoleDataDirSDDL(userSID string) string {
	return "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + userSID + ")"
}
