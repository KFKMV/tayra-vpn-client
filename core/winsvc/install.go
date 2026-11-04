package winsvc

import "time"

// Настройки службы в SCM (docs/08-windows-architecture.md, «Процессы и права»). Их ставит Install (разработка и
// проверка в CI) и установщик (W4) — одни и те же значения; TestInstallConfig (Windows) читает их обратно из SCM.

// RecoveryDelays — перезапуск службы после сбоя: через 2 с, 5 с, затем каждые 30 с. Счётчик сбоев сбрасывается
// через RecoveryResetSeconds без сбоев.
var RecoveryDelays = []time.Duration{2 * time.Second, 5 * time.Second, 30 * time.Second}

// RecoveryResetSeconds — сутки без сбоев обнуляют счётчик (снова 2 с первой паузой).
const RecoveryResetSeconds = 24 * 60 * 60

// RequiredPrivileges — SERVICE_REQUIRED_PRIVILEGES_INFO: всё остальное SCM убирает из токена службы, даже у
// LocalSystem (SeImpersonatePrivilege, SeDebugPrivilege, SeBackupPrivilege и др.):
//   - SeChangeNotifyPrivilege — обход проверки прохода по папкам (без него ломаются обычные файловые операции);
//   - SeTcbPrivilege — WTSQueryUserToken: пользователь сессии клиента канала;
//   - SeLoadDriverPrivilege — драйвер Wintun при первом создании адаптера (W1; проверить на Windows, что этого
//     списка хватает sing-tun и WFP).
//
// SeImpersonatePrivilege намеренно нет: службе нужен только уровень «идентификация» клиента канала, для него это право
// не требуется, а оно — частая ступень повышения прав.
var RequiredPrivileges = []string{"SeChangeNotifyPrivilege", "SeTcbPrivilege", "SeLoadDriverPrivilege"}

// ServiceDependencies — служба стартует после сетевого стека: Nsi (хранилище сетевых интерфейсов) и TcpIp, — и после
// BFE (Base Filtering Engine, служба WFP): без неё сессия WFP не открывается, и kill switch, который при «Подключать VPN
// при включении компьютера» служба ставит первым действием (решение владельца 03.11.2026), отказал бы при загрузке
// Windows, если служба стартовала раньше BFE. BFE выключена — Windows сама не запустит и службу TayraVpn (это видно в
// «Службах» и в журнале событий «Система»): без WFP подключения без утечек всё равно нет.
var ServiceDependencies = []string{"Nsi", "TcpIp", "BFE"}

// ServiceDescription — описание в «Службах».
const ServiceDescription = "Tayra VPN tunnel service: keeps the VPN connection for the Tayra app."
