# PC Care, этап 1. Windows 11 x64, Python 3.10+ (64-bit), без сторонних библиотек.
import base64, ctypes, json, os, queue, re, stat, subprocess, threading, time, winreg
import tkinter as tk
from ctypes import wintypes as wt
from tkinter import messagebox, ttk

WINDIR = os.environ["SystemRoot"]
LOCAL = os.environ["LOCALAPPDATA"]
PS = os.path.join(WINDIR, r"System32\WindowsPowerShell\v1.0\powershell.exe")
DATA = os.path.join(LOCAL, "PcCare")
LOG = os.path.join(DATA, "journal.jsonl")
BACKUP = os.path.join(DATA, "startup_backup.json")
REPARSE = stat.FILE_ATTRIBUTE_REPARSE_POINT
os.makedirs(DATA, exist_ok=True)

shell32 = ctypes.WinDLL("shell32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
kernel32.WaitForSingleObject.restype = wt.DWORD
kernel32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
kernel32.CloseHandle.argtypes = [wt.HANDLE]
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]


# ---------- Общие функции ----------
def size(n):
    if n is None:
        return "Недоступно"
    n = float(n)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.2f} ТБ"


def journal(action, result):
    row = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "action": action, "result": result}
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")


def encode(script):
    return base64.b64encode(script.encode("utf-16-le")).decode()


def ps(script, env=None, timeout=90):
    full = ("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8;try{" + script +
            "}catch{@{__error=$_.Exception.Message}|ConvertTo-Json -Compress}")
    r = subprocess.run([PS, "-NoProfile", "-NonInteractive", "-EncodedCommand", encode(full)],
                       capture_output=True, timeout=timeout, creationflags=0x08000000,
                       env={**os.environ, **(env or {})})
    out = r.stdout.decode("utf-8-sig", "replace").strip()
    if not out:
        raise RuntimeError("Windows не вернула данные")
    data = json.loads(out)
    if "__error" in data:
        raise RuntimeError(data["__error"])
    return data


class SEI(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("fMask", wt.ULONG), ("hwnd", wt.HWND),
                ("lpVerb", wt.LPCWSTR), ("lpFile", wt.LPCWSTR), ("lpParameters", wt.LPCWSTR),
                ("lpDirectory", wt.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wt.HINSTANCE),
                ("lpIDList", ctypes.c_void_p), ("lpClass", wt.LPCWSTR), ("hkeyClass", wt.HKEY),
                ("dwHotKey", wt.DWORD), ("hIcon", wt.HANDLE), ("hProcess", wt.HANDLE)]


def elevated(script):
    """Запрашивает UAC для одной операции и возвращает её код завершения."""
    info = SEI()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x40 | 0x100  # NOCLOSEPROCESS | NOASYNC
    info.lpVerb = "runas"
    info.lpFile = PS
    info.lpParameters = "-NoProfile -NonInteractive -EncodedCommand " + encode(script)
    info.nShow = 0
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        err = ctypes.get_last_error()
        if err == 1223:
            raise RuntimeError("Запрос прав администратора отклонён. Ничего не изменено.")
        raise ctypes.WinError(err)
    try:
        kernel32.WaitForSingleObject(info.hProcess, 0xFFFFFFFF)
        code = wt.DWORD()
        if not kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        return code.value
    finally:
        kernel32.CloseHandle(info.hProcess)


# ---------- Сведения о ПК ----------
INFO = r"""
$r=@{};$e=@()
try{$r.cpu=@(Get-CimInstance Win32_Processor|%{@{name=$_.Name;cores=$_.NumberOfCores;
 threads=$_.NumberOfLogicalProcessors;load=$_.LoadPercentage;max=$_.MaxClockSpeed}})
}catch{$e+="Процессор: $($_.Exception.Message)"}
try{$r.perf=(Get-CimInstance Win32_PerfFormattedData_Counters_ProcessorInformation -Filter "Name='_Total'").PercentProcessorPerformance}catch{}
try{$r.gpu=@(Get-CimInstance Win32_VideoController|?{$_.PNPDeviceID -like 'PCI\*'}|%{
 $g=$_;$m=$null;$k=$null
 try{$k=Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Enum\$($g.PNPDeviceID)"
 $m=(Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$($k.Driver)").'HardwareInformation.qwMemorySize'}catch{}
 @{name=$g.Name;id=$g.PNPDeviceID;loc=$k.LocationInformation;mem=$m;driver=$g.DriverVersion}})
}catch{$e+="Видеокарты: $($_.Exception.Message)"}
try{$o=Get-CimInstance Win32_OperatingSystem
 $r.ram=@{total=[int64]$o.TotalVisibleMemorySize*1024;free=[int64]$o.FreePhysicalMemory*1024;
 installed=(Get-CimInstance Win32_PhysicalMemory|Measure-Object Capacity -Sum).Sum}
}catch{$e+="Память: $($_.Exception.Message)"}
try{$r.disks=@(Get-PhysicalDisk|%{@{id=[string]$_.DeviceId;name=$_.FriendlyName;type=[string]$_.MediaType;size=$_.Size}})
}catch{$e+="Накопители: $($_.Exception.Message)"}
try{$map=@{};$pts=@{}
 Get-Partition|%{$n=[string]$_.DiskNumber;$a=@($_.AccessPaths)
  $q=@($a|?{$_ -and -not $_.StartsWith('\\?\')})
  $a|?{$_ -and $_.StartsWith('\\?\')}|%{$map[$_]=$n;$pts[$_]=$q}}
 $r.vols=@(Get-Volume|?{[string]$_.DriveType -eq 'Fixed'}|%{
  $p=@($pts[$_.Path]|?{$_});$l=[string]$_.DriveLetter
  if(-not $p.Count -and $l -match '^[A-Z]$'){$p=@("${l}:\")}
  if($p.Count){@{disk=$map[$_.Path];points=$p;size=$_.Size;free=$_.SizeRemaining;fs=$_.FileSystem}}})
}catch{$e+="Тома: $($_.Exception.Message)"}
$r.errors=$e
$r|ConvertTo-Json -Depth 6 -Compress
"""


def nvidia():
    """Загрузка и температура NVIDIA, ключ: (шина, устройство)."""
    exe = os.path.join(WINDIR, r"System32\nvidia-smi.exe")
    result = {}
    if not os.path.isfile(exe):
        return result
    try:
        r = subprocess.run([exe, "--query-gpu=pci.bus_id,utilization.gpu,temperature.gpu",
                            "--format=csv,noheader,nounits"], capture_output=True, text=True,
                           timeout=15, creationflags=0x08000000)
        for line in r.stdout.splitlines():
            bus, load, temp = [x.strip() for x in line.split(",")]
            parts = bus.split(":")
            result[(int(parts[-2], 16), int(parts[-1].split(".")[0], 16))] = (load, temp)
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        pass
    return result


def get_info():
    data = ps(INFO)
    sensors = nvidia()
    for g in data.get("gpu") or []:
        m = re.search(r"\((\d+),(\d+),(\d+)\)", g.get("loc") or "")
        loc = (int(m[1]), int(m[2])) if m else None
        vid = (g.get("id") or "").upper()
        g["kind"] = "Тип не определён"
        if "VEN_10DE" in vid:
            g["kind"] = "Дискретная"
        elif "VEN_8086" in vid and loc:
            g["kind"] = "Встроенная" if loc[0] == 0 else "Дискретная"
        load, temp = sensors.get(loc, ("", "")) if "VEN_10DE" in vid else ("", "")
        g["load"] = load + " %" if load.isdigit() else "Датчик недоступен"
        g["temp"] = temp + " °C" if temp.isdigit() else "Датчик недоступен"
    return data


# ---------- Очистка ----------
def temp_roots():
    return [("Временные файлы пользователя", os.path.join(LOCAL, "Temp")),
            ("Дампы сбоев приложений", os.path.join(LOCAL, "CrashDumps")),
            ("Временные файлы Windows", os.path.join(WINDIR, "Temp"))]


def identity(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns


def is_reparse(path):
    return bool(os.lstat(path).st_file_attributes & REPARSE)


def scan_temp(drive, hours):
    items, errors, now = [], [], time.time()
    for title, root in temp_roots():
        if os.path.splitdrive(root)[0].upper() != drive or not os.path.isdir(root):
            continue
        if is_reparse(root):
            errors.append(f"{root}: каталог является ссылкой, пропущен")
            continue
        stack = [root]
        while stack:
            folder = stack.pop()
            try:
                with os.scandir(folder) as it:
                    paths = [x.path for x in it]
            except OSError as e:
                errors.append(f"{folder}: {e.strerror}")
                continue
            for path in paths:
                try:
                    st = os.lstat(path)
                except OSError as e:
                    errors.append(f"{path}: {e.strerror}")
                    continue
                if st.st_file_attributes & REPARSE:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    stack.append(path)
                elif stat.S_ISREG(st.st_mode) and now - max(st.st_mtime, st.st_ctime) >= hours * 3600:
                    items.append({"cat": title, "root": root, "path": path,
                                  "size": st.st_size, "ident": identity(st)})
    return items, errors


def safe_delete(item):
    root, path = item["root"], item["path"]
    current = root
    if is_reparse(root):
        raise RuntimeError("каталог стал ссылкой")
    for part in os.path.relpath(path, root).split(os.sep):
        if part == "..":
            raise RuntimeError("путь вне разрешённого каталога")
        current = os.path.join(current, part)
        if is_reparse(current):
            raise RuntimeError("в пути появилась ссылка")
    real_root = os.path.normcase(os.path.realpath(root))
    real_path = os.path.normcase(os.path.realpath(path))
    if os.path.commonpath([real_root, real_path]) != real_root:
        raise RuntimeError("путь вне разрешённого каталога")
    if identity(os.lstat(path)) != item["ident"]:
        raise RuntimeError("файл изменился после поиска")
    os.unlink(path)


def clean(items):
    done, freed, skipped = [], 0, []
    for item in items:
        try:
            safe_delete(item)
            done.append(item["path"])
            freed += item["size"]
        except (OSError, RuntimeError, ValueError) as e:
            reason = str(e)
            if getattr(e, "winerror", None) == 32:
                reason = "занят другой программой"
            elif getattr(e, "winerror", None) == 5:
                reason = "нет доступа"
            skipped.append((item["path"], reason))
    journal("Очистка", {"deleted": len(done), "bytes": freed, "skipped": len(skipped)})
    return done, freed, skipped


class RBINFO(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("size", ctypes.c_longlong), ("count", ctypes.c_longlong)]


def bin_info(drive):
    info = RBINFO()
    info.cbSize = ctypes.sizeof(info)
    hr = shell32.SHQueryRecycleBinW(ctypes.c_wchar_p(drive + "\\"), ctypes.byref(info))
    if hr:
        raise RuntimeError(f"Не удалось прочитать корзину: 0x{hr & 0xFFFFFFFF:08X}")
    return info.size, info.count


def bin_empty(drive):
    before = bin_info(drive)
    if before[1]:
        hr = shell32.SHEmptyRecycleBinW(None, ctypes.c_wchar_p(drive + "\\"), 7)
        if hr:
            raise RuntimeError(f"Корзина не очищена: 0x{hr & 0xFFFFFFFF:08X}")
    after = bin_info(drive)
    journal("Очистка корзины", {"drive": drive, "before": before, "after": after})
    return before, after


# ---------- Диски ----------
def disk_operation(letter, kind):
    if not re.fullmatch("[A-Z]", letter):
        raise RuntimeError("Нужен том с буквой")
    media = "SSD" if kind == "trim" else "HDD"
    body = {
        "analyze": f"""$v=Get-CimInstance Win32_Volume -Filter "DriveLetter='{letter}:'"
$a=Invoke-CimMethod -InputObject $v -MethodName DefragAnalysis
if($a.ReturnValue -ne 0){{exit (100+$a.ReturnValue)}}
$x=1000+[int]$a.DefragAnalysis.FilePercentFragmentation
if($a.DefragRecommended){{$x+=1000}};exit $x""",
        "defrag": f"Optimize-Volume -DriveLetter {letter} -Defrag;exit 0",
        "trim": f"Optimize-Volume -DriveLetter {letter} -ReTrim;exit 0"}[kind]
    # Тип носителя повторно проверяется уже внутри процесса с повышенными правами.
    code = elevated(f"""$ErrorActionPreference='Stop'
try{{$n=[string](Get-Partition -DriveLetter {letter}).DiskNumber
$d=@(Get-PhysicalDisk|?{{[string]$_.DeviceId -eq $n}})
if($d.Count -ne 1 -or [string]$d[0].MediaType -ne '{media}'){{exit 10}}
{body}}}catch{{exit 20}}""")
    if kind == "analyze" and 1000 <= code <= 2100:
        advice = "рекомендована" if code >= 2000 else "не требуется"
        text = f"Фрагментация файлов: {code % 1000} %. Дефрагментация {advice}."
    elif code == 0 and kind != "analyze":
        text = "Windows сообщила об успешном завершении операции."
    elif code == 10:
        text = f"Отменено: носитель не подтверждён как {media}."
    elif code == 20:
        text = ("Windows отклонила операцию. Возможно, том или накопитель её не поддерживает. "
                "Подробности ищите в журнале событий Windows.")
    else:
        text = f"Операция не выполнена, код {code}."
    journal(f"Диск {letter}: {kind}", text)
    return text


# ---------- Память ----------
def get_processes():
    rows = ps(r"""$s=(Get-Process -Id $PID).SessionId
@{p=@(Get-Process|?{$_.SessionId -eq $s -and $_.Id -ne $PID}|%{@{id=$_.Id;name=$_.ProcessName;
ws=$_.WorkingSet64;h=$_.MainWindowHandle.ToInt64();title=$_.MainWindowTitle;path=$_.Path}})}|ConvertTo-Json -Depth 4 -Compress""")["p"]
    base = os.path.normcase(WINDIR) + os.sep
    for p in rows:
        path = os.path.normcase(p.get("path") or "")
        p["can"] = bool(p["h"] and path and not path.startswith(base) and p["id"] != os.getpid())
    return sorted(rows, key=lambda p: -p["ws"])


def close_app(p):
    handle = kernel32.OpenProcess(0x100000, False, p["id"])  # только SYNCHRONIZE
    if not handle:
        raise RuntimeError("Процесс уже закрыт или недоступен. Обновите список.")
    try:
        pid = wt.DWORD()
        user32.GetWindowThreadProcessId(p["h"], ctypes.byref(pid))
        if pid.value != p["id"]:
            raise RuntimeError("Окно изменилось. Обновите список.")
        if not user32.PostMessageW(p["h"], 0x10, 0, 0):
            raise RuntimeError("Windows не разрешила отправить запрос на закрытие.")
        closed = kernel32.WaitForSingleObject(handle, 20000) == 0
    finally:
        kernel32.CloseHandle(handle)
    text = ("Приложение закрыто." if closed else
            "Приложение всё ещё работает: возможно, оно ждёт вашего ответа, закрытие отменено "
            "или программа осталась в фоне. Принудительно процесс не завершался.")
    journal("Закрытие " + p["name"], text)
    return text


# ---------- Автозагрузка ----------
RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPROVED = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved" + "\\"
STARTUP = os.path.join(os.environ["APPDATA"], r"Microsoft\Windows\Start Menu\Programs\Startup")


def load_backup():
    try:
        with open(BACKUP, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_backup(data):
    tmp = BACKUP + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, BACKUP)


def read_flag(hive, sub, name):
    try:
        with winreg.OpenKey(hive, APPROVED + sub) as k:
            return winreg.QueryValueEx(k, name)[0]
    except FileNotFoundError:
        return None


def write_flag(sub, name, value):
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, APPROVED + sub, 0, winreg.KEY_SET_VALUE) as k:
        if value is None:
            try:
                winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(k, name, 0, winreg.REG_BINARY, value)
    if read_flag(winreg.HKEY_CURRENT_USER, sub, name) != value:
        raise RuntimeError("Повторное чтение не подтвердило изменение")


def command_path(cmd):
    cmd = os.path.expandvars(cmd.strip())
    m = re.match(r'"([^"]+)"', cmd) or re.match(r"(.+?\.exe)(?:\s|$)", cmd, re.I)
    return m[1] if m else cmd


def get_startup():
    rows, saved = [], load_backup()
    for hive, scope in ((winreg.HKEY_CURRENT_USER, "Пользователь"),
                        (winreg.HKEY_LOCAL_MACHINE, "Все пользователи")):
        try:
            with winreg.OpenKey(hive, RUN) as k:
                for i in range(winreg.QueryInfoKey(k)[1]):
                    name, value, _ = winreg.EnumValue(k, i)
                    if name:
                        rows.append({"name": name, "path": command_path(str(value)), "sub": "Run",
                                     "scope": scope, "flag": read_flag(hive, "Run", name)})
        except FileNotFoundError:
            pass
    if os.path.isdir(STARTUP):
        for name in os.listdir(STARTUP):
            if name.lower() != "desktop.ini":
                rows.append({"name": name, "path": os.path.join(STARTUP, name),
                             "sub": "StartupFolder", "scope": "Пользователь",
                             "flag": read_flag(winreg.HKEY_CURRENT_USER, "StartupFolder", name)})
    try:
        pubs = ps(r"""$w=New-Object -ComObject WScript.Shell
$list=ConvertFrom-Json $env:PCCARE_PATHS
@{r=@(foreach($p in $list.p){$c='';try{if($p -like '*.lnk'){$p=$w.CreateShortcut($p).TargetPath}
$c=[string](Get-Item -LiteralPath $p).VersionInfo.CompanyName}catch{};$c})}|ConvertTo-Json -Compress""",
                  {"PCCARE_PATHS": json.dumps({"p": [r["path"] for r in rows]})})["r"]
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
        pubs = []
    for i, r in enumerate(rows):
        r["pub"] = (pubs[i] if i < len(pubs) else "") or "Не определён"
        r["on"] = not (r["flag"] and r["flag"][0] & 1)
        r["key"] = r["sub"] + "|" + r["name"]
        r["user"] = r["scope"] == "Пользователь"
        r["saved"] = r["user"] and r["key"] in saved
    return rows


def startup_disable(r):
    old = read_flag(winreg.HKEY_CURRENT_USER, r["sub"], r["name"])
    if old and old[0] & 1:
        raise RuntimeError("Запись уже отключена")
    saved = load_backup()
    saved[r["key"]] = old.hex() if old else None
    save_backup(saved)  # сначала копия, потом изменение
    filetime = int((time.time() + 11644473600) * 10**7)
    write_flag(r["sub"], r["name"], b"\x03\0\0\0" + filetime.to_bytes(8, "little"))
    journal("Автозагрузка отключена", r["name"])
    return "Запись отключена, исходное состояние сохранено."


def startup_restore(r):
    saved = load_backup()
    if r["key"] not in saved:
        raise RuntimeError("Нет сохранённого состояния для этой записи")
    old = saved[r["key"]]
    write_flag(r["sub"], r["name"], bytes.fromhex(old) if old else None)
    del saved[r["key"]]
    save_backup(saved)
    journal("Автозагрузка восстановлена", r["name"])
    return "Исходное состояние восстановлено и проверено."


# ---------- Интерфейс ----------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("PC Care")
        self.geometry("1080x720")
        self.minsize(860, 560)
        self.q, self.busy, self.buttons = queue.Queue(), False, []
        self.volumes, self.files, self.checked, self.rows = {}, {}, set(), {}
        self.status = tk.StringVar(value="Готово")
        self.drive = tk.StringVar()
        self.age = tk.IntVar(value=24)
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=8, pady=8)
        foot = ttk.Frame(self)
        foot.pack(fill="x", padx=8, pady=(0, 8))
        ttk.Label(foot, textvariable=self.status).pack(side="left")
        self.bar = ttk.Progressbar(foot, mode="indeterminate", length=160)
        self.bar.pack(side="right")
        self.build()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(100, self.poll)
        self.refresh()

    def tab(self, title):
        f = ttk.Frame(self.tabs, padding=10)
        self.tabs.add(f, text=title)
        return f

    def button(self, parent, text, cmd):
        b = ttk.Button(parent, text=text, command=cmd)
        b.pack(side="left", padx=(0, 6))
        self.buttons.append(b)
        return b

    def line(self, parent):
        f = ttk.Frame(parent)
        f.pack(fill="x", pady=(0, 8))
        return f

    def table(self, parent, cols, tree=False):
        f = ttk.Frame(parent)
        f.pack(fill="both", expand=True)
        t = ttk.Treeview(f, columns=[c[0] for c in cols], selectmode="browse",
                         show="tree headings" if tree else "headings")
        for name, width in cols:
            t.heading(name, text=name)
            t.column(name, width=width)
        s = ttk.Scrollbar(f, command=t.yview)
        t.configure(yscrollcommand=s.set)
        s.pack(side="right", fill="y")
        t.pack(fill="both", expand=True)
        return t

    def picker(self, parent):
        ttk.Label(parent, text="Том:").pack(side="left")
        c = ttk.Combobox(parent, textvariable=self.drive, state="readonly", width=7)
        c.pack(side="left", padx=6)
        c.bind("<<ComboboxSelected>>", lambda e: self.volume_changed())
        return c

    def build(self):
        f = self.tab("Мой ПК")
        self.button(self.line(f), "Обновить сведения", self.refresh)
        self.canvas = tk.Canvas(f, highlightthickness=0)
        s = ttk.Scrollbar(f, command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=s.set)
        s.pack(side="right", fill="y")
        self.canvas.pack(fill="both", expand=True)
        self.cards = ttk.Frame(self.canvas)
        win = self.canvas.create_window(0, 0, anchor="nw", window=self.cards)
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(win, width=e.width))
        self.cards.bind("<Configure>", lambda e: self.canvas.configure(
            scrollregion=self.canvas.bbox("all")))

        f = self.tab("Очистка")
        bar = self.line(f)
        self.pick1 = self.picker(bar)
        ttk.Label(bar, text="Старше, часов:").pack(side="left")
        ttk.Spinbox(bar, from_=0, to=8760, width=6, textvariable=self.age).pack(side="left", padx=6)
        self.button(bar, "Найти временные файлы", self.find_temp)
        self.button(bar, "Очистить выбранное", self.clean_temp)
        bar = self.line(f)
        self.button(bar, "Посмотреть корзину", self.show_bin)
        self.button(bar, "Очистить корзину", self.empty_bin)
        self.sel = tk.StringVar(value="Щелчок по строке ставит или снимает отметку")
        ttk.Label(f, textvariable=self.sel).pack(anchor="w")
        self.ft = self.table(f, [("Размер", 110)], tree=True)
        self.ft.column("#0", width=800)
        self.ft.bind("<ButtonRelease-1>", self.toggle)

        f = self.tab("Диски")
        bar = self.line(f)
        self.pick2 = self.picker(bar)
        self.hdd1 = self.button(bar, "Проанализировать HDD", lambda: self.disk("analyze"))
        self.hdd2 = self.button(bar, "Дефрагментировать HDD", lambda: self.disk("defrag"))
        self.ssd = self.button(bar, "Выполнить ReTRIM", lambda: self.disk("trim"))
        self.note = tk.StringVar()
        ttk.Label(f, textvariable=self.note, wraplength=900).pack(anchor="w")

        f = self.tab("Память")
        bar = self.line(f)
        self.button(bar, "Анализировать память", self.show_memory)
        self.button(bar, "Закрыть выбранное приложение", self.close_selected)
        self.mt = self.table(f, [("Процесс", 200), ("PID", 70), ("Рабочий набор", 120),
                                 ("Окно", 380), ("Закрытие", 120)])

        f = self.tab("Автозагрузка")
        bar = self.line(f)
        self.button(bar, "Показать автозагрузку", self.show_startup)
        self.button(bar, "Отключить выбранное", self.disable_selected)
        self.button(bar, "Восстановить запись", self.restore_selected)
        self.st = self.table(f, [("Название", 280), ("Издатель", 240), ("Состояние", 120),
                                 ("Область", 150), ("Откат", 120)])

        f = self.tab("Журнал")
        self.button(self.line(f), "Обновить журнал", self.show_log)
        self.log = tk.Text(f, wrap="word", state="disabled")
        self.log.pack(fill="both", expand=True)

    # Одновременно выполняется только одна операция.
    def run(self, title, work, done):
        if self.busy:
            return
        self.busy, self.started, self.op = True, time.time(), title
        for b in self.buttons:
            b.state(["disabled"])
        for c in (self.pick1, self.pick2):
            c.configure(state="disabled")
        self.bar.start(12)

        def worker():
            try:
                self.q.put((done, work(), None))
            except Exception as e:
                self.q.put((done, None, e))
        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        try:
            done, result, error = self.q.get_nowait()
        except queue.Empty:
            if self.busy:
                self.status.set(f"{self.op}… {int(time.time() - self.started)} с")
        else:
            self.busy = False
            self.bar.stop()
            self.status.set("Ошибка" if error else "Готово")
            for b in self.buttons:
                b.state(["!disabled"])
            for c in (self.pick1, self.pick2):
                c.configure(state="readonly")
            self.disk_buttons()
            if error:
                journal(self.op, "Ошибка: " + str(error))
                messagebox.showerror(self.op, str(error))
            else:
                done(result)
        self.after(100, self.poll)

    def on_close(self):
        if self.busy and not messagebox.askyesno(
                "Операция выполняется", "Закрыть окно? Операция Windows может продолжиться в фоне."):
            return
        self.destroy()

    def message(self, text):
        messagebox.showinfo("Результат", text)

    # Мой ПК
    def refresh(self):
        self.run("Чтение сведений", get_info, self.render)

    def card(self, title, rows):
        f = ttk.LabelFrame(self.cards, text=title, padding=10)
        f.pack(fill="x", pady=5, padx=4)
        for i, (a, b) in enumerate(rows):
            ttk.Label(f, text=a, width=30).grid(row=i, column=0, sticky="w")
            ttk.Label(f, text=str(b), wraplength=650).grid(row=i, column=1, sticky="w")

    def render(self, d):
        for w in self.cards.winfo_children():
            w.destroy()
        for c in d.get("cpu") or []:
            freq = (f"{c['max'] * d['perf'] / 100000:.2f} ГГц (оценка по счётчику Windows)"
                    if c.get("max") and d.get("perf") else "Недоступно")
            self.card("Процессор", [
                ("Модель", (c["name"] or "Не определена").strip()),
                ("Ядра / потоки", f"{c['cores']} / {c['threads']}"),
                ("Загрузка", "Недоступно" if c["load"] is None else f"{c['load']} %"),
                ("Частота", freq), ("Температура", "Датчик недоступен")])
        for g in d.get("gpu") or []:
            mem = g["mem"] if isinstance(g["mem"], int) and g["mem"] > 0 else None
            self.card("Видеокарта", [
                ("Модель", g["name"]), ("Тип", g["kind"]), ("Выделенная видеопамять", size(mem)),
                ("Загрузка", g["load"]), ("Температура", g["temp"]), ("Драйвер", g["driver"])])
        if d.get("ram"):
            m = d["ram"]
            self.card("Оперативная память", [
                ("Установлено", size(m["installed"])), ("Доступно Windows", size(m["total"])),
                ("Используется", size(m["total"] - m["free"])), ("Свободно для программ", size(m["free"]))])
        self.volumes, vols = {}, d.get("vols") or []
        disks = {x["id"]: x for x in d.get("disks") or []}

        def vol_rows(items):
            return [("Том " + ", ".join(v["points"]),
                     f"{size(v['size'])}, свободно {size(v['free'])}, {v['fs'] or 'ФС не определена'}")
                    for v in items]
        for key, x in disks.items():
            kind = x["type"] if x["type"] in ("SSD", "HDD") else "Тип не определён"
            self.card("Накопитель", [("Модель", x["name"]), ("Тип", kind), ("Ёмкость", size(x["size"]))]
                      + vol_rows([v for v in vols if v["disk"] == key]))
        other = [v for v in vols if v["disk"] not in disks]
        if other:
            self.card("Тома без определённого накопителя", vol_rows(other))
        if d.get("errors"):
            self.card("Не удалось прочитать", [("", e) for e in d["errors"]])
        self.card("Настройка CPU и GPU", [("Состояние", "Доступен только мониторинг")])
        for v in vols:
            for p in v["points"]:
                if re.fullmatch(r"[A-Za-z]:\\", p):
                    self.volumes[p[:2].upper()] = disks.get(v["disk"], {}).get("type", "")
        names = sorted(self.volumes)
        self.pick1["values"] = self.pick2["values"] = names
        if self.drive.get() not in names:
            self.drive.set(names[0] if names else "")
            self.clear_files()
        self.disk_buttons()

    def volume_changed(self):
        self.clear_files()
        self.disk_buttons()

    def disk_buttons(self):
        kind = self.volumes.get(self.drive.get(), "")
        for b, need in ((self.hdd1, "HDD"), (self.hdd2, "HDD"), (self.ssd, "SSD")):
            b.state(["!disabled" if kind == need and not self.busy else "disabled"])
        self.note.set({"HDD": "HDD: доступны анализ и дефрагментация.",
                       "SSD": "SSD: доступен ReTRIM, дефрагментация заблокирована."}.get(
            kind, "Тип носителя не определён, обслуживание заблокировано."))

    # Очистка
    def clear_files(self):
        self.ft.delete(*self.ft.get_children())
        self.files, self.checked = {}, set()
        self.sel.set("Щелчок по строке ставит или снимает отметку")

    def find_temp(self):
        drive = self.drive.get()
        try:
            hours = max(0, self.age.get())
        except tk.TclError:
            return self.message("Укажите возраст файлов целым числом часов.")
        if drive:
            self.run("Поиск временных файлов", lambda: scan_temp(drive, hours), self.show_files)

    def show_files(self, result):
        items, errors = result
        self.clear_files()
        groups = {}
        for x in items:
            groups.setdefault(x["cat"], []).append(x)
        for cat, xs in groups.items():
            parent = self.ft.insert("", "end", text=f"☐ {cat} ({len(xs)})",
                                    values=(size(sum(x["size"] for x in xs)),))
            for x in sorted(xs, key=lambda x: -x["size"]):
                iid = self.ft.insert(parent, "end", text="☐ " + x["path"], values=(size(x["size"]),))
                self.files[iid] = x
        self.sel.set(f"Найдено: {len(items)}, {size(sum(x['size'] for x in items))}. "
                     f"Недоступных мест: {len(errors)}. Ничего не удалено.")
        if errors:
            journal("Поиск: недоступно", errors[:100])

    def toggle(self, event):
        iid = self.ft.identify_row(event.y)
        if self.busy or not iid or "indicator" in self.ft.identify_element(event.x, event.y):
            return
        kids = self.ft.get_children(iid)
        targets = kids or (iid,)
        if any(x not in self.files for x in targets):
            return  # пустая категория после очистки
        on = not all(x in self.checked for x in targets)
        for x in targets:
            (self.checked.add if on else self.checked.discard)(x)
            self.ft.item(x, text=("☑ " if on else "☐ ") + self.files[x]["path"])
        parent = iid if kids else self.ft.parent(iid)
        full = all(x in self.checked for x in self.ft.get_children(parent))
        self.ft.item(parent, text=("☑" if full else "☐") + self.ft.item(parent, "text")[1:])
        total = sum(self.files[x]["size"] for x in self.checked)
        self.sel.set(f"Отмечено: {len(self.checked)}, {size(total)}")

    def clean_temp(self):
        items = [self.files[x] for x in self.checked]
        if not items:
            return self.message("Сначала отметьте файлы.")
        total = sum(x["size"] for x in items)
        sample = "\n".join(x["path"] for x in items[:8])
        more = f"\n…и ещё {len(items) - 8}, все отмечены в списке" if len(items) > 8 else ""
        if not messagebox.askyesno("Безвозвратное удаление",
                                   f"Удалить файлов: {len(items)}, {size(total)}?\n"
                                   f"Восстановить их из корзины будет нельзя.\n\n{sample}{more}",
                                   icon="warning", default="no"):
            return

        def done(result):
            deleted, freed, skipped = result
            gone = set(deleted)
            for iid in [i for i, x in self.files.items() if x["path"] in gone]:
                self.ft.delete(iid)
                self.checked.discard(iid)
                del self.files[iid]
            self.sel.set("Отчёт показан. Для точных итогов повторите поиск.")
            win = tk.Toplevel(self)
            win.title("Очистка завершена частично" if skipped else "Очистка завершена")
            text = tk.Text(win, width=110, height=24, wrap="word")
            text.pack(fill="both", expand=True)
            text.insert("1.0", f"Выбрано: {len(items)}, {size(total)}\n"
                               f"Удалено: {len(deleted)}, {size(freed)}\nПропущено: {len(skipped)}\n"
                               "Свободное место могло измениться на другую величину.\n\n"
                        + "\n".join(f"{p}: {why}" for p, why in skipped))
            text.configure(state="disabled")
        self.run("Очистка", lambda: clean(items), done)

    def show_bin(self):
        d = self.drive.get()
        if d:
            self.run("Чтение корзины", lambda: bin_info(d), lambda r: self.message(
                f"Корзина тома {d}\nОбъектов: {r[1]}\nОбъём: {size(r[0])}"))

    def empty_bin(self):
        d = self.drive.get()
        if not d:
            return

        def ask(r):
            if not r[1]:
                return self.message(f"Корзина тома {d} пуста.")
            if messagebox.askyesno("Очистить корзину",
                                   f"Том {d}: объектов {r[1]}, {size(r[0])}.\nУдалить безвозвратно?",
                                   icon="warning", default="no"):
                self.run("Очистка корзины", lambda: bin_empty(d), lambda x: self.message(
                    f"Было: {x[0][1]}, {size(x[0][0])}\nОсталось: {x[1][1]}, {size(x[1][0])}"))
        self.run("Чтение корзины", lambda: bin_info(d), ask)

    # Диски
    def disk(self, kind):
        d = self.drive.get()
        name = {"analyze": "Анализ HDD", "defrag": "Дефрагментация HDD", "trim": "ReTRIM"}[kind]
        if messagebox.askyesno(name, f"{name}, том {d}. Windows запросит права администратора. Продолжить?"):
            self.run(name, lambda: disk_operation(d[0], kind), self.message)

    # Память и автозагрузка
    def fill(self, table, rows, values):
        table.delete(*table.get_children())
        self.rows[table] = {table.insert("", "end", values=values(r)): r for r in rows}

    def selected(self, table):
        s = table.selection()
        if not s:
            self.message("Сначала выберите строку.")
            return None
        return self.rows[table][s[0]]

    def show_memory(self):
        self.run("Анализ памяти", get_processes, lambda rows: self.fill(self.mt, rows, lambda p: (
            p["name"], p["id"], size(p["ws"]), p["title"] or "", "Доступно" if p["can"] else "Недоступно")))

    def close_selected(self):
        p = self.selected(self.mt)
        if not p:
            return
        if not p["can"]:
            return self.message("Это системный процесс, фоновая программа или само приложение.")
        if messagebox.askyesno("Закрыть приложение", f"Отправить {p['name']} обычный запрос на закрытие?"):
            self.run("Закрытие приложения", lambda: close_app(p), self.message)

    def show_startup(self):
        self.run("Чтение автозагрузки", get_startup, lambda rows: self.fill(self.st, rows, lambda r: (
            r["name"], r["pub"], "Включена" if r["on"] else "Отключена", r["scope"],
            "Доступен" if r["saved"] else "")))

    def startup_done(self, text):
        self.message(text)
        self.show_startup()

    def disable_selected(self):
        r = self.selected(self.st)
        if not r:
            return
        if not r["user"] or not r["on"]:
            return self.message("Можно отключить только включённую пользовательскую запись.")
        if messagebox.askyesno("Автозагрузка", f"Отключить «{r['name']}»? Программа не удаляется."):
            self.run("Отключение записи", lambda: startup_disable(r), self.startup_done)

    def restore_selected(self):
        r = self.selected(self.st)
        if not r:
            return
        if not r["saved"]:
            return self.message("Эта запись не отключалась через приложение.")
        self.run("Восстановление записи", lambda: startup_restore(r), self.startup_done)

    def show_log(self):
        try:
            with open(LOG, encoding="utf-8") as f:
                lines = f.readlines()[-500:]
        except FileNotFoundError:
            lines = ["Журнал пуст"]
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.insert("1.0", "".join(reversed(lines)))
        self.log.configure(state="disabled")


if __name__ == "__main__":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except OSError:
        pass
    App().mainloop()
