package main

import (
	"bufio"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/fsnotify/fsnotify"
	"image/color"
)

const (
	AppName       = "Bastet Security"
	BaseDir       = "C:\\BastetSecurity"
	DBDir         = BaseDir + "\\DB"
	QuarantineDir = BaseDir + "\\Quarantine"
	LogDir        = BaseDir + "\\logs"
	IntegratedDB  = DBDir + "\\integrated_db.bin"
	CacheDB       = DBDir + "\\file_cache.json"
	QLogFile      = LogDir + "\\quarantine_log.json"
	ConfigFile    = BaseDir + "\\config.json"
	AllowListFile = LogDir + "\\allowlist.txt" // 追加
)

var MalwareSourceURLs = []string{
	"https://clamavdb.c3sl.ufpr.br/main.cvd",
	"https://clamavdb.c3sl.ufpr.br/daily.cvd",
}

var (
	modkernel32       = syscall.NewLazyDLL("kernel32.dll")
	procSetPriority   = modkernel32.NewProc("SetPriorityClass")
	GetCurrentProcess = modkernel32.NewProc("GetCurrentProcess")
	modUser32         = syscall.NewLazyDLL("user32.dll")
	procMessageBeep   = modUser32.NewProc("MessageBeep")
	modShell32        = syscall.NewLazyDLL("shell32.dll")
	procIsAdmin       = modShell32.NewProc("IsUserAnAdmin")
	procShellExecute  = modShell32.NewProc("ShellExecuteW")
)

const (
	HIGH_PRIORITY_CLASS = 0x00000080
	MB_ICONASTERISK     = 0x00000040
)

type FileMeta struct {
	Size    int64  `json:"s"`
	ModTime int64  `json:"t"`
	Hash    string `json:"h"`
}

type Config struct {
	RealTimeEnabled bool      `json:"realtime_enabled"`
	SilentMode      bool      `json:"silent_mode"`
	Exclusions      []string  `json:"exclusions"`
	CPULimit        float64   `json:"cpu_limit"`
	MemoryLimit     float64   `json:"memory_limit"`
	LastUpdate      time.Time `json:"last_update"`
	AutoUpdate      bool      `json:"auto_update"`
	UpdateInterval  int       `json:"update_interval"`
}

type QuarantineEntry struct {
	OriginalPath string    `json:"original_path"`
	QuarantineID string    `json:"quarantine_id"`
	Date         time.Time `json:"date"`
	Selected     bool      `json:"-"`
}

type DetectedFile struct {
	Path     string
	Hash     string
	Selected bool
}

type BastetApp struct {
	app           fyne.App
	window        fyne.Window
	mainStack     *fyne.Container
	progressBar   *widget.ProgressBar
	statusLabel   *widget.Label
	pathLabel     *widget.Label
	notifyBtn     *widget.Button
	notifications []string

	malwareDB  map[[32]byte]struct{}
	dbMutex    sync.RWMutex
	fileCache  map[string]FileMeta
	cacheMutex sync.RWMutex
	cancelFunc context.CancelFunc
	isScanning int32
	isUpdating int32

	config    Config
	allowList map[string]struct{} // ホワイトリスト(メモリ用)
	alMutex   sync.RWMutex
	threats   []*DetectedFile
	qEntries  []*QuarantineEntry

	threatListUI *widget.List
	qListUI      *widget.List
	threatMutex  sync.RWMutex

	stopBtn    *widget.Button
	actionBox  *fyne.Container
	scanBtnBox *fyne.Container

	currentPath  atomic.Value
	totalFiles   int64
	scannedFiles int64

	pages map[string]fyne.CanvasObject
}

func isAdmin() bool {
	ret, _, _ := procIsAdmin.Call()
	return ret != 0
}

func runAsAdmin() {
	exe, _ := os.Executable()
	cwd, _ := os.Getwd()
	args, _ := syscall.UTF16PtrFromString(strings.Join(os.Args[1:], " "))
	verb, _ := syscall.UTF16PtrFromString("runas")
	path, _ := syscall.UTF16PtrFromString(exe)
	dir, _ := syscall.UTF16PtrFromString(cwd)
	procShellExecute.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(args)), uintptr(unsafe.Pointer(dir)), 1)
	os.Exit(0)
}

func setupDefenderExclusion() {
	exePath, _ := os.Executable()
	baseName := filepath.Base(exePath)
	cmd1 := exec.Command("powershell", "-Command", fmt.Sprintf("Add-MpPreference -ExclusionProcess '%s'", baseName))
	cmd1.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd1.Run()
}

func main() {
	if !isAdmin() {
		runAsAdmin()
	}
	setupDefenderExclusion()
	for _, dir := range []string{DBDir, QuarantineDir, LogDir} {
		_ = os.MkdirAll(dir, 0755)
	}
	setHighPriority()

	a := app.NewWithID("com.bastet.security.turbo")
	w := a.NewWindow(AppName)

	s := &BastetApp{
		app:           a,
		window:        w,
		progressBar:   widget.NewProgressBar(),
		statusLabel:   widget.NewLabel("システムは正常です"),
		pathLabel:     widget.NewLabel(""),
		malwareDB:     make(map[[32]byte]struct{}),
		fileCache:     make(map[string]FileMeta),
		allowList:     make(map[string]struct{}),
		threats:       []*DetectedFile{},
		qEntries:      []*QuarantineEntry{},
		notifications: []string{},
		pages:         make(map[string]fyne.CanvasObject),
	}
	s.currentPath.Store("")

	s.loadConfig()
	s.loadAllowList() // 追加
	s.loadIntegratedDB()
	s.loadCacheDB()
	s.loadQuarantineLog()

	iconRes, _ := fyne.LoadResourceFromPath("icon.png")
	if iconRes != nil {
		a.SetIcon(iconRes)
		w.SetIcon(iconRes)
	}

	if desk, ok := a.(desktop.App); ok {
		m := fyne.NewMenu(AppName,
			fyne.NewMenuItem("メイン画面を表示", func() { w.Show() }),
			fyne.NewMenuItem("終了", func() { a.Quit() }),
		)
		desk.SetSystemTrayMenu(m)
	}

	w.SetCloseIntercept(func() {
		w.Hide()
	})

	w.SetContent(s.buildLayout())
	w.Resize(fyne.NewSize(1000, 700))

	go s.startRealTimeProtection()
	go s.runAutoUpdateCheck()

	w.ShowAndRun()
}

// ホワイトリスト読み込み
func (s *BastetApp) loadAllowList() {
	f, err := os.Open(AllowListFile)
	if err != nil {
		return
	}
	defer f.Close()
	s.alMutex.Lock()
	defer s.alMutex.Unlock()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		h := strings.TrimSpace(sc.Text())
		if len(h) == 64 {
			s.allowList[h] = struct{}{}
		}
	}
}

// ホワイトリスト保存
func (s *BastetApp) saveAllowList() {
	s.alMutex.RLock()
	defer s.alMutex.RUnlock()
	f, err := os.Create(AllowListFile)
	if err != nil {
		return
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for h := range s.allowList {
		w.WriteString(h + "\n")
	}
	w.Flush()
}

func (s *BastetApp) runAutoUpdateCheck() {
	for {
		if s.config.AutoUpdate {
			threshold := time.Duration(s.config.UpdateInterval) * time.Hour
			if time.Since(s.config.LastUpdate) >= threshold {
				s.downloadAndUpdateDB()
			}
		}
		time.Sleep(30 * time.Minute)
	}
}

func setHighPriority() {
	handle, _, _ := GetCurrentProcess.Call()
	_, _, _ = procSetPriority.Call(handle, uintptr(HIGH_PRIORITY_CLASS))
}

func (s *BastetApp) buildLayout() fyne.CanvasObject {
	bg := canvas.NewRectangle(color.NRGBA{R: 18, G: 22, B: 30, A: 255})
	s.notifyBtn = widget.NewButtonWithIcon("", theme.InfoIcon(), s.showNotificationList)
	s.updateNotifyCount()

	settingsBtn := widget.NewButtonWithIcon("", theme.SettingsIcon(), func() { s.showPage("settings") })
	topBar := container.NewHBox(layout.NewSpacer(), s.notifyBtn, settingsBtn)

	s.mainStack = container.NewStack(s.getPage("main"))
	content := container.NewBorder(container.NewPadded(topBar), nil, nil, nil, s.mainStack)
	return container.NewStack(bg, content)
}

func (s *BastetApp) getPage(name string) fyne.CanvasObject {
	if p, ok := s.pages[name]; ok && name == "scan" {
		return p
	}
	var page fyne.CanvasObject
	switch name {
	case "main":
		page = s.buildMainMenu()
	case "scan":
		page = s.buildScanPage()
	case "quarantine":
		page = s.buildQuarantinePage()
	case "settings":
		page = s.buildSettingsPage()
	}
	s.pages[name] = page
	return page
}

func (s *BastetApp) showPage(name string) {
	s.mainStack.Objects = []fyne.CanvasObject{s.getPage(name)}
	s.mainStack.Refresh()
}

func (s *BastetApp) buildMainMenu() fyne.CanvasObject {
	var statusImg *canvas.Image
	var statusText *canvas.Text
	if s.config.RealTimeEnabled {
		statusImg = canvas.NewImageFromFile("icon.png")
		statusText = canvas.NewText("コンピューターは保護されています", color.NRGBA{R: 0, G: 255, B: 127, A: 255})
	} else {
		statusImg = canvas.NewImageFromFile("non-protect.png")
		statusText = canvas.NewText("リアルタイム保護がオフです", color.NRGBA{R: 255, G: 69, B: 58, A: 255})
	}
	statusImg.FillMode = canvas.ImageFillContain
	statusImg.SetMinSize(fyne.NewSize(150, 150))
	statusText.TextStyle = fyne.TextStyle{Bold: true}
	statusText.Alignment = fyne.TextAlignCenter
	statusText.TextSize = 24

	updateLabel := widget.NewLabel("")
	updateLabel.Alignment = fyne.TextAlignCenter
	go func() {
		for {
			if s.config.LastUpdate.IsZero() {
				updateLabel.SetText("ウイルス定義: 未更新")
			} else {
				diff := time.Since(s.config.LastUpdate)
				days := int(diff.Hours()) / 24
				hours := int(diff.Hours()) % 24
				updateLabel.SetText(fmt.Sprintf("ウイルス定義更新: %d日 %d時間前です", days, hours))
			}
			time.Sleep(1 * time.Minute)
		}
	}()

	scanBtn := s.buildMenuCard("スキャン", theme.SearchIcon(), "システムを検査します", func() { s.showPage("scan") })
	quarBtn := s.buildMenuCard("隔離室", theme.HistoryIcon(), "検知したファイルを管理", func() { s.showPage("quarantine") })
	setBtn := s.buildMenuCard("設定", theme.SettingsIcon(), "保護設定の変更", func() { s.showPage("settings") })

	cards := container.NewGridWithColumns(3, scanBtn, quarBtn, setBtn)
	return container.NewVBox(layout.NewSpacer(), container.NewCenter(statusImg), container.NewCenter(statusText), container.NewCenter(updateLabel), container.NewPadded(cards), layout.NewSpacer())
}

func (s *BastetApp) buildMenuCard(title string, icon fyne.Resource, desc string, action func()) fyne.CanvasObject {
	btn := widget.NewButtonWithIcon(title, icon, action)
	label := widget.NewLabelWithStyle(desc, fyne.TextAlignCenter, fyne.TextStyle{Italic: true})
	return container.NewVBox(btn, container.NewCenter(label))
}

func (s *BastetApp) buildScanPage() fyne.CanvasObject {
	backBtn := widget.NewButtonWithIcon("戻る", theme.NavigateBackIcon(), func() { s.showPage("main") })
	s.threatListUI = widget.NewList(
		func() int { s.threatMutex.RLock(); defer s.threatMutex.RUnlock(); return len(s.threats) },
		func() fyne.CanvasObject { return container.NewHBox(widget.NewCheck("", nil), widget.NewLabel("")) },
		func(id widget.ListItemID, item fyne.CanvasObject) {
			s.threatMutex.RLock()
			if id >= len(s.threats) {
				s.threatMutex.RUnlock()
				return
			}
			t := s.threats[id]
			s.threatMutex.RUnlock()
			box := item.(*fyne.Container)
			check := box.Objects[0].(*widget.Check)
			check.SetChecked(t.Selected)
			check.OnChanged = func(b bool) { t.Selected = b }
			box.Objects[1].(*widget.Label).SetText(t.Path)
		},
	)
	s.stopBtn = widget.NewButtonWithIcon("停止", theme.CancelIcon(), func() {
		if s.cancelFunc != nil {
			s.cancelFunc()
		}
	})
	s.stopBtn.Hide()

	s.scanBtnBox = container.NewGridWithColumns(3,
		widget.NewButton("スマート", func() { s.startScan("C:\\Windows\\System32") }),
		widget.NewButton("フルスキャン", func() { s.startScan("C:\\") }),
		widget.NewButton("フォルダ選択", func() {
			dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
				if uri != nil {
					s.startScan(uri.Path())
				}
			}, s.window)
		}),
	)
	s.actionBox = container.NewHBox(
		widget.NewButtonWithIcon("クリア", theme.DeleteIcon(), func() {
			s.threatMutex.Lock()
			s.threats = []*DetectedFile{}
			s.threatMutex.Unlock()
			s.threatListUI.Refresh()
			s.actionBox.Hide()
		}),
		layout.NewSpacer(),
		widget.NewButton("許可", func() { s.processSelected(false, true) }),
		widget.NewButton("隔離", func() { s.processSelected(false, false) }),
		widget.NewButton("削除", func() { s.processSelected(true, false) }),
	)
	s.actionBox.Hide()
	top := container.NewVBox(backBtn, s.scanBtnBox, s.statusLabel, s.pathLabel, s.progressBar, container.NewCenter(s.stopBtn))
	return container.NewBorder(top, s.actionBox, nil, nil, s.threatListUI)
}

func (s *BastetApp) startScan(rootPath string) {
	if !atomic.CompareAndSwapInt32(&s.isScanning, 0, 1) {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancelFunc = cancel
	s.threatMutex.Lock()
	s.threats = []*DetectedFile{}
	s.threatMutex.Unlock()
	s.threatListUI.Refresh()

	s.statusLabel.SetText("スキャン中...")
	s.progressBar.SetValue(0)
	atomic.StoreInt64(&s.totalFiles, 0)
	atomic.StoreInt64(&s.scannedFiles, 0)
	s.scanBtnBox.Hide()
	s.stopBtn.Show()
	s.actionBox.Hide()

	paths := make(chan string, 10000)
	go func() {
		defer close(paths)
		_ = filepath.WalkDir(rootPath, func(p string, d os.DirEntry, err error) error {
			select {
			case <-ctx.Done():
				return fmt.Errorf("stop")
			default:
				if err == nil && !d.IsDir() {
					atomic.AddInt64(&s.totalFiles, 1)
					paths <- p
				}
				return nil
			}
		})
	}()

	numCPUs := float64(runtime.NumCPU())
	workerCount := int(numCPUs * s.config.CPULimit)
	if workerCount < 1 {
		workerCount = 1
	}

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range paths {
				select {
				case <-ctx.Done():
					return
				default:
					s.scanFile(p)
					atomic.AddInt64(&s.scannedFiles, 1)
				}
			}
		}()
	}

	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.refreshUISafe()
			}
		}
	}()

	go func() {
		wg.Wait()
		cancel()
		atomic.StoreInt32(&s.isScanning, 0)
		fyne.Do(func() {
			s.stopBtn.Hide()
			s.scanBtnBox.Show()
			if len(s.threats) > 0 {
				s.actionBox.Show()
				s.statusLabel.SetText(fmt.Sprintf("脅威検出: %d 件", len(s.threats)))
			} else {
				s.statusLabel.SetText("完了: 脅威なし")
			}
			s.progressBar.SetValue(1.0)
			s.threatListUI.Refresh()
			s.saveCacheDB()
		})
	}()
}

func (s *BastetApp) refreshUISafe() {
	val := s.currentPath.Load()
	p := ""
	if val != nil {
		p = val.(string)
	}
	scanned := atomic.LoadInt64(&s.scannedFiles)
	total := atomic.LoadInt64(&s.totalFiles)
	fyne.Do(func() {
		s.pathLabel.SetText(p)
		if total > 0 {
			s.progressBar.SetValue(float64(scanned) / float64(total))
		}
	})
}

func (s *BastetApp) isExcluded(p string) bool {
	low := strings.ToLower(p)
	if strings.Contains(low, strings.ToLower(QuarantineDir)) {
		return true
	}
	for _, ex := range s.config.Exclusions {
		if strings.HasPrefix(low, strings.ToLower(ex)) {
			return true
		}
	}
	return false
}

func (s *BastetApp) scanFile(p string) {
	s.currentPath.Store(p)
	if s.isExcluded(p) {
		return
	}
	info, err := os.Stat(p)
	if err != nil {
		return
	}
	s.cacheMutex.RLock()
	cached, exists := s.fileCache[p]
	s.cacheMutex.RUnlock()

	// ホワイトリスト照合
	var hs string
	if exists && cached.Size == info.Size() && cached.ModTime == info.ModTime().Unix() {
		hs = cached.Hash
	} else {
		h, err := calculateSHA256(p)
		if err != nil {
			return
		}
		hs = hex.EncodeToString(h[:])
		s.cacheMutex.Lock()
		s.fileCache[p] = FileMeta{info.Size(), info.ModTime().Unix(), hs}
		s.cacheMutex.Unlock()
	}

	// 許可済みならスキップ
	s.alMutex.RLock()
	_, allowed := s.allowList[hs]
	s.alMutex.RUnlock()
	if allowed {
		return
	}

	hb, _ := hex.DecodeString(hs)
	var k [32]byte
	copy(k[:], hb)
	s.dbMutex.RLock()
	_, mal := s.malwareDB[k]
	s.dbMutex.RUnlock()
	if mal {
		s.addDetected(p, hs)
	}
}

func (s *BastetApp) addDetected(p, h string) {
	s.threatMutex.Lock()
	defer s.threatMutex.Unlock()
	for _, t := range s.threats {
		if t.Path == p {
			return
		}
	}
	s.threats = append(s.threats, &DetectedFile{p, h, true})
}

func (s *BastetApp) processSelected(del, allow bool) {
	go func() {
		s.threatMutex.Lock()
		var rem []*DetectedFile
		var targets []*DetectedFile
		for _, t := range s.threats {
			if t.Selected {
				targets = append(targets, t)
			} else {
				rem = append(rem, t)
			}
		}
		s.threatMutex.Unlock()

		for _, t := range targets {
			if allow {
				// 許可リストに追加
				s.alMutex.Lock()
				s.allowList[t.Hash] = struct{}{}
				s.alMutex.Unlock()
			} else if del {
				_ = os.Remove(t.Path)
			} else {
				s.quarantineFile(t.Path)
			}
		}

		if allow {
			s.saveAllowList() // allowlist.txtを更新
		}

		fyne.Do(func() {
			s.threatMutex.Lock()
			s.threats = rem
			s.threatMutex.Unlock()
			s.threatListUI.Refresh()
			if len(rem) == 0 {
				s.actionBox.Hide()
				s.statusLabel.SetText("完了: 脅威なし")
			} else {
				s.statusLabel.SetText(fmt.Sprintf("脅威検出: %d 件", len(rem)))
			}
		})
	}()
}

func calculateSHA256(p string) ([32]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return [32]byte{}, err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.CopyBuffer(hash, f, make([]byte, 32*1024)); err != nil {
		return [32]byte{}, err
	}
	var res [32]byte
	copy(res[:], hash.Sum(nil))
	return res, nil
}

func (s *BastetApp) startRealTimeProtection() {
	watcher, _ := fsnotify.NewWatcher()
	defer watcher.Close()
	userHome, _ := os.UserHomeDir()
	watchDirs := []string{filepath.Join(userHome, "Downloads"), filepath.Join(userHome, "Desktop")}
	for _, d := range watchDirs {
		_ = watcher.Add(d)
	}
	for {
		select {
		case ev, ok := <-watcher.Events:
			if !ok || !s.config.RealTimeEnabled {
				continue
			}
			if ev.Op&(fsnotify.Write|fsnotify.Create) != 0 {
				if !strings.HasSuffix(strings.ToLower(ev.Name), ".tmp") {
					go s.handleRealTimeEvent(ev.Name)
				}
			}
		}
	}
}

func (s *BastetApp) handleRealTimeEvent(p string) {
	time.Sleep(1200 * time.Millisecond)
	if s.isExcluded(p) {
		return
	}
	h, err := calculateSHA256(p)
	if err != nil {
		return
	}
	hs := hex.EncodeToString(h[:])

	// 許可済みならスルー
	s.alMutex.RLock()
	_, allowed := s.allowList[hs]
	s.alMutex.RUnlock()
	if allowed {
		return
	}

	s.dbMutex.RLock()
	_, mal := s.malwareDB[h]
	s.dbMutex.RUnlock()
	if mal {
		s.quarantineFile(p)
		msg := "検知・隔離: " + filepath.Base(p)
		s.notifications = append(s.notifications, "["+time.Now().Format("15:04")+"] "+msg)
		fyne.Do(func() { s.updateNotifyCount() })
		if !s.config.SilentMode {
			s.app.SendNotification(fyne.NewNotification("脅威ブロック", msg))
			procMessageBeep.Call(uintptr(MB_ICONASTERISK))
		}
	}
}

func (s *BastetApp) buildQuarantinePage() fyne.CanvasObject {
	backBtn := widget.NewButtonWithIcon("戻る", theme.NavigateBackIcon(), func() { s.showPage("main") })
	s.qListUI = widget.NewList(
		func() int { return len(s.qEntries) },
		func() fyne.CanvasObject { return container.NewHBox(widget.NewCheck("", nil), widget.NewLabel("")) },
		func(id widget.ListItemID, item fyne.CanvasObject) {
			if id >= len(s.qEntries) {
				return
			}
			e := s.qEntries[id]
			box := item.(*fyne.Container)
			check := box.Objects[0].(*widget.Check)
			check.SetChecked(e.Selected)
			check.OnChanged = func(b bool) { e.Selected = b }
			box.Objects[1].(*widget.Label).SetText(e.OriginalPath)
		},
	)
	restoreBtn := widget.NewButton("元に戻す", func() {
		var rem []*QuarantineEntry
		for _, e := range s.qEntries {
			if e.Selected {
				os.Rename(filepath.Join(QuarantineDir, e.QuarantineID+".bastet"), e.OriginalPath)
			} else {
				rem = append(rem, e)
			}
		}
		s.qEntries = rem
		s.saveQuarantineLog()
		s.qListUI.Refresh()
	})
	return container.NewBorder(backBtn, restoreBtn, nil, nil, s.qListUI)
}

func (s *BastetApp) quarantineFile(p string) {
	id := hex.EncodeToString([]byte(p + time.Now().String()))
	dest := filepath.Join(QuarantineDir, id+".bastet")
	if os.Rename(p, dest) == nil {
		s.qEntries = append(s.qEntries, &QuarantineEntry{p, id, time.Now(), false})
		s.saveQuarantineLog()
		fyne.Do(func() {
			if s.qListUI != nil {
				s.qListUI.Refresh()
			}
		})
	}
}

func (s *BastetApp) buildSettingsPage() fyne.CanvasObject {
	backBtn := widget.NewButtonWithIcon("戻る", theme.NavigateBackIcon(), func() { s.showPage("main") })
	rtCheck := widget.NewCheck("リアルタイム保護", func(b bool) { s.config.RealTimeEnabled = b; s.saveConfig(); s.showPage("main") })
	rtCheck.SetChecked(s.config.RealTimeEnabled)
	silentCheck := widget.NewCheck("サイレントモード", func(b bool) { s.config.SilentMode = b; s.saveConfig() })
	silentCheck.SetChecked(s.config.SilentMode)
	autoUpdateCheck := widget.NewCheck("定義ファイルの自動更新を有効にする", func(b bool) { s.config.AutoUpdate = b; s.saveConfig() })
	autoUpdateCheck.SetChecked(s.config.AutoUpdate)

	intervalRadio := widget.NewRadioGroup([]string{"12時間毎", "1日毎", "3日毎 (危険)"}, func(val string) {
		switch val {
		case "12時間毎":
			s.config.UpdateInterval = 12
		case "1日毎":
			s.config.UpdateInterval = 24
		case "3日毎 (危険)":
			s.config.UpdateInterval = 72
		}
		s.saveConfig()
	})
	switch s.config.UpdateInterval {
	case 12:
		intervalRadio.SetSelected("12時間毎")
	case 24:
		intervalRadio.SetSelected("1日毎")
	case 72:
		intervalRadio.SetSelected("3日毎 (危険)")
	}

	cpuLabel := widget.NewLabel(fmt.Sprintf("CPU使用制限: %.0f%%", s.config.CPULimit*100))
	cpuSlider := widget.NewSlider(0.1, 1.0)
	cpuSlider.Step = 0.1
	cpuSlider.SetValue(s.config.CPULimit)
	cpuSlider.OnChanged = func(v float64) {
		s.config.CPULimit = math.Round(v*10) / 10
		cpuLabel.SetText(fmt.Sprintf("CPU使用制限: %.0f%%", s.config.CPULimit*100))
		s.saveConfig()
	}

	memLabel := widget.NewLabel(fmt.Sprintf("メモリ使用制限: %.0f%%", s.config.MemoryLimit*100))
	memSlider := widget.NewSlider(0.1, 1.0)
	memSlider.Step = 0.1
	memSlider.SetValue(s.config.MemoryLimit)
	memSlider.OnChanged = func(v float64) {
		s.config.MemoryLimit = math.Round(v*10) / 10
		memLabel.SetText(fmt.Sprintf("メモリ使用制限: %.0f%%", s.config.MemoryLimit*100))
		s.saveConfig()
	}

	clearCacheBtn := widget.NewButtonWithIcon("キャッシュクリア", theme.DeleteIcon(), func() {
		dialog.ShowConfirm("キャッシュクリア", "キャッシュを削除しますか？", func(b bool) {
			if b {
				s.cacheMutex.Lock()
				s.fileCache = make(map[string]FileMeta)
				s.cacheMutex.Unlock()
				os.Remove(CacheDB)
			}
		}, s.window)
	})

	// 許可リスト（テキストファイル）をリセット
	resetAllowListBtn := widget.NewButtonWithIcon("許可リストのリセット", theme.ViewRefreshIcon(), func() {
		dialog.ShowConfirm("リセット", "許可したハッシュをすべて削除しますか？", func(b bool) {
			if b {
				s.alMutex.Lock()
				s.allowList = make(map[string]struct{})
				s.alMutex.Unlock()
				os.Remove(AllowListFile)
			}
		}, s.window)
	})

	freeMemBtn := widget.NewButtonWithIcon("メモリ解放", theme.ViewRefreshIcon(), func() { debug.FreeOSMemory(); runtime.GC() })
	addExBtn := widget.NewButton("除外フォルダを追加", func() {
		dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
			if uri != nil {
				s.config.Exclusions = append(s.config.Exclusions, uri.Path())
				s.saveConfig()
				s.showPage("settings")
			}
		}, s.window)
	})

	updateBtn := widget.NewButton("今すぐウイルス定義更新", s.downloadAndUpdateDB)

	scrollContent := container.NewVBox(
		widget.NewLabelWithStyle("基本設定", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		rtCheck, silentCheck,
		widget.NewSeparator(),
		widget.NewLabelWithStyle("アップデート設定", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		autoUpdateCheck, widget.NewLabel("更新間隔:"), intervalRadio, updateBtn,
		widget.NewSeparator(),
		widget.NewLabelWithStyle("パフォーマンス制限", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		cpuLabel, cpuSlider, memLabel, memSlider, container.NewGridWithColumns(2, clearCacheBtn, freeMemBtn),
		widget.NewSeparator(),
		widget.NewLabelWithStyle("除外・許可設定", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		addExBtn, resetAllowListBtn,
	)
	return container.NewBorder(backBtn, nil, nil, nil, container.NewVScroll(scrollContent))
}

func (s *BastetApp) showNotificationList() {
	if len(s.notifications) == 0 {
		dialog.ShowInformation("通知", "新しい通知はありません", s.window)
		return
	}
	var d dialog.Dialog
	content := widget.NewList(func() int { return len(s.notifications) }, func() fyne.CanvasObject { return widget.NewLabel("") }, func(id widget.ListItemID, item fyne.CanvasObject) {
		item.(*widget.Label).SetText(s.notifications[id])
	})
	clearBtn := widget.NewButton("すべて削除", func() {
		s.notifications = []string{}
		s.updateNotifyCount()
		d.Hide()
	})
	d = dialog.NewCustom("通知履歴", "閉じる", container.NewBorder(nil, clearBtn, nil, nil, content), s.window)
	d.Resize(fyne.NewSize(400, 300))
	d.Show()
}

func (s *BastetApp) updateNotifyCount() {
	count := len(s.notifications)
	if count == 0 {
		s.notifyBtn.SetText("")
		s.notifyBtn.Importance = widget.MediumImportance
	} else {
		s.notifyBtn.SetText(fmt.Sprintf("%d", count))
		s.notifyBtn.Importance = widget.HighImportance
	}
	s.notifyBtn.Refresh()
}

func (s *BastetApp) downloadAndUpdateDB() {
	if !atomic.CompareAndSwapInt32(&s.isUpdating, 0, 1) {
		return
	}
	go func() {
		defer atomic.StoreInt32(&s.isUpdating, 0)
		s.notifications = append(s.notifications, "["+time.Now().Format("15:04")+"] DB更新を開始...")
		fyne.Do(func() { s.updateNotifyCount() })
		client := &http.Client{Timeout: 600 * time.Second}
		for _, url := range MalwareSourceURLs {
			resp, err := client.Get(url)
			if err != nil {
				continue
			}
			tmp := filepath.Join(DBDir, filepath.Base(url))
			f, _ := os.Create(tmp)
			io.Copy(f, resp.Body)
			f.Close()
			resp.Body.Close()
			if strings.HasSuffix(url, ".cvd") {
				s.processCVDFile(tmp)
			} else {
				s.processDBFile(tmp)
			}
			os.Remove(tmp)
		}
		s.config.LastUpdate = time.Now()
		s.saveConfig()
		s.saveIntegratedDB()
		s.notifications = append(s.notifications, "["+time.Now().Format("15:04")+"] DB更新完了")
		fyne.Do(func() {
			s.updateNotifyCount()
			if s.mainStack != nil {
				s.showPage("main")
			}
		})
	}()
}

func (s *BastetApp) processCVDFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(512, 0); err != nil {
		return
	}
	zr, err := zlib.NewReader(f)
	if err != nil {
		return
	}
	defer zr.Close()
	s.extractHashesFromReader(zr)
}

func (s *BastetApp) processDBFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	s.extractHashesFromReader(f)
}

func (s *BastetApp) extractHashesFromReader(r io.Reader) {
	sc := bufio.NewScanner(r)
	s.dbMutex.Lock()
	defer s.dbMutex.Unlock()
	for sc.Scan() {
		line := sc.Text()
		parts := strings.Split(line, ":")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if len(p) == 64 {
				if hb, err := hex.DecodeString(p); err == nil {
					var k [32]byte
					copy(k[:], hb)
					s.malwareDB[k] = struct{}{}
				}
			}
		}
	}
}

func (s *BastetApp) loadIntegratedDB() {
	f, err := os.Open(IntegratedDB)
	if err != nil {
		return
	}
	defer f.Close()
	s.dbMutex.Lock()
	defer s.dbMutex.Unlock()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if hb, err := hex.DecodeString(strings.TrimSpace(sc.Text())); err == nil && len(hb) == 32 {
			var k [32]byte
			copy(k[:], hb)
			s.malwareDB[k] = struct{}{}
		}
	}
}

func (s *BastetApp) saveIntegratedDB() {
	s.dbMutex.RLock()
	defer s.dbMutex.RUnlock()
	f, _ := os.Create(IntegratedDB)
	defer f.Close()
	w := bufio.NewWriter(f)
	for h := range s.malwareDB {
		w.WriteString(hex.EncodeToString(h[:]) + "\n")
	}
	w.Flush()
}

func (s *BastetApp) loadCacheDB()       { if d, err := os.ReadFile(CacheDB); err == nil { _ = json.Unmarshal(d, &s.fileCache) } }
func (s *BastetApp) saveCacheDB()       { s.cacheMutex.RLock(); d, _ := json.Marshal(s.fileCache); s.cacheMutex.RUnlock(); _ = os.WriteFile(CacheDB, d, 0644) }
func (s *BastetApp) loadQuarantineLog() { if d, err := os.ReadFile(QLogFile); err == nil { _ = json.Unmarshal(d, &s.qEntries) } }
func (s *BastetApp) saveQuarantineLog() { d, _ := json.Marshal(s.qEntries); _ = os.WriteFile(QLogFile, d, 0644) }
func (s *BastetApp) loadConfig() {
	s.config = Config{RealTimeEnabled: true, SilentMode: false, Exclusions: []string{"C:\\Windows"}, CPULimit: 1.0, MemoryLimit: 1.0, AutoUpdate: true, UpdateInterval: 24}
	if d, err := os.ReadFile(ConfigFile); err == nil { _ = json.Unmarshal(d, &s.config) }
}
func (s *BastetApp) saveConfig() { d, _ := json.Marshal(s.config); _ = os.WriteFile(ConfigFile, d, 0644) }
