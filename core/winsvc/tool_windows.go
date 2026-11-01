//go:build windows

package winsvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// ToolCall — команда администратора службе по каналу команд (tayra-service.exe set-device, connect, disconnect, status,
// wg-key; docs/08, «Команды администратора»): та же проверка сервера, что у интерфейса (PID службы TayraVpn из SCM =
// GetNamedPipeServerProcessId канала, иначе vpn_service_spoofed), затем hello и запрос. Служба принимает такой клиент,
// только если это её же tayra-service.exe, запущенный с повышением (ClientPolicy.Tool).
func ToolCall(method string, params any) (json.RawMessage, error) {
	pid, err := servicePID()
	if err != nil {
		return nil, err
	}
	f, h, err := openToolPipe(CmdPipe)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // ответ прочитан или вызов уже провален; ошибка закрытия ничего не меняет
	var server uint32
	if err := windows.GetNamedPipeServerProcessId(h, &server); err != nil {
		return nil, fmt.Errorf("pipe server process: %w", err)
	}
	if server != pid {
		// Служба могла перезапуститься между вопросом SCM и открытием канала: второй вопрос.
		if pid2, err := servicePID(); err != nil || pid2 != server {
			return nil, errors.New("vpn_service_spoofed: the pipe is not served by the TayraVpn service")
		}
	}
	if err := f.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return nil, err
	}
	if _, err := toolRound(f, 1, MethodHello, HelloParams{Protocol: ProtocolVersion, Build: "tayra-service " + Build + " (admin tool)"}); err != nil {
		return nil, err
	}
	return toolRound(f, 2, method, params)
}

// openToolPipe — канал name на уровне «идентификация» (как интерфейс) и асинхронным дескриптором
// (FILE_FLAG_OVERLAPPED): только такой os.File в Go поддерживает срок ожидания (SetDeadline), у синхронного —
// «file type does not support deadline». Свободного экземпляра нет (ERROR_PIPE_BUSY) — повтор до 5 с.
func openToolPipe(name string) (*os.File, windows.Handle, error) {
	p16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, 0, err
	}
	deadline := time.Now().Add(5 * time.Second)
	var h windows.Handle
	for {
		h, err = windows.CreateFile(p16, windows.GENERIC_READ|windows.FILE_WRITE_DATA, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("vpn_service_unavailable: open %s: %w", name, err)
	}
	return os.NewFile(uintptr(h), name), h, nil
}

func toolRound(f *os.File, id uint64, method string, params any) (json.RawMessage, error) {
	req := Request{ID: id, Method: method}
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		req.Params = b
	}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := WriteFrame(f, b); err != nil {
		return nil, err
	}
	body, err := ReadFrame(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	var r Response
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: response: %w", method, err)
	}
	if r.Error != nil {
		return nil, r.Error
	}
	return r.Result, nil
}

// servicePID — PID запущенной службы TayraVpn (SCM).
func servicePID() (uint32, error) {
	m, err := mgr.Connect()
	if err != nil {
		return 0, fmt.Errorf("vpn_service_unavailable: service manager: %w", err)
	}
	defer m.Disconnect() //nolint:errcheck // только чтение состояния; ошибка отключения ничего не меняет
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return 0, fmt.Errorf("vpn_service_unavailable: service %s is not installed: %w", ServiceName, err)
	}
	defer s.Close() //nolint:errcheck // то же
	st, err := s.Query()
	if err != nil {
		return 0, fmt.Errorf("vpn_service_unavailable: query %s: %w", ServiceName, err)
	}
	if st.ProcessId == 0 {
		return 0, fmt.Errorf("vpn_service_unavailable: service %s is not running", ServiceName)
	}
	return st.ProcessId, nil
}
