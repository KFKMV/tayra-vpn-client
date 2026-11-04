package winsvc

import (
	"fmt"

	"github.com/kfkmv/android-vpn-client/core/engine"
)

// События питания службы (PowerEvent SCM — WM_POWERBROADCAST, winuser.h; их нет в golang.org/x/sys/windows). Файл без
// вызовов Windows: решение по событию проверяют тесты на Linux (power_test.go).
const (
	pbtAPMSUSPEND           = 0x4
	pbtAPMRESUMESUSPEND     = 0x7
	pbtAPMPOWERSTATUSCHANGE = 0xA
	pbtAPMRESUMEAUTOMATIC   = 0x12
	pbtPOWERSETTINGCHANGE   = 0x8013
)

// ResumeWhy — причина в строках журнала автомата при пробуждении («resume after sleep or hibernation: restoring …»).
const ResumeWhy = "resume after sleep or hibernation"

func powerEventName(t uint32) string {
	switch t {
	case pbtAPMSUSPEND:
		return "suspend"
	case pbtAPMRESUMESUSPEND:
		return "resume (user)"
	case pbtAPMRESUMEAUTOMATIC:
		return "resume (automatic)"
	case pbtAPMPOWERSTATUSCHANGE:
		return "power status change"
	case pbtPOWERSETTINGCHANGE:
		return "power setting change"
	}
	return fmt.Sprintf("event 0x%x", t)
}

// resumer — автомат службы для пробуждения (service.Machine; в тестах — заглушка).
type resumer interface {
	Resumed(why string) error
}

// onPowerEvent — событие питания: строка журнала; пробуждение — автомат возвращает VPN в то состояние, которое было
// (service.Machine.Resumed; решение владельца 03.11.2026). Пробуждение после сна и после гибернации — одно и то же
// событие, в том числе «Завершение работы» с быстрым запуском Windows: это гибернация ядра, служба не перезапускается,
// и метка BootMark (первый запуск после включения) тут ни при чём. Действует только PBT_APMRESUMEAUTOMATIC: Windows
// присылает его при каждом пробуждении; PBT_APMRESUMESUSPEND приходит вслед, если за компьютером человек, — второй
// раз проверять подключение незачем (только строка журнала).
func onPowerEvent(m resumer, log engine.Logger, event uint32) {
	log.Log(engine.LevelInfo, "power event: "+powerEventName(event))
	if event != pbtAPMRESUMEAUTOMATIC {
		return
	}
	if err := m.Resumed(ResumeWhy); err != nil {
		log.Log(engine.LevelError, "resume is not handled: "+err.Error())
	}
}
