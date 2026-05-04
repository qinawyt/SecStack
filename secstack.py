#!/usr/bin/env python3
"""
SecStack Network Auditor v1.0
Comprehensive WiFi/LAN security auditing toolkit with PyQt6 GUI.

Required tools (install via apt/brew/pacman):
  nmap, arp-scan, masscan, netdiscover, nikto, aircrack-ng, metasploit
"""

import sys, os, re, json, socket, subprocess, datetime, ipaddress, shutil, struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

from PyQt6.QtWidgets import *
from PyQt6.QtCore import *
from PyQt6.QtGui import *


# ──────────────────────────── constants ────────────────────────────────────────

APP_VERSION = "1.0"

TOOLS = {
    "nmap":         "Network mapper – port/service/OS detection",
    "arp-scan":     "Fast ARP host discovery",
    "masscan":      "High-speed TCP port scanner",
    "netdiscover":  "Passive ARP discovery  (optional – nmap fallback available)",
    "nikto":        "Web server vulnerability scanner",
    "airodump-ng":  "WiFi network sniffer  (in /usr/local/sbin – see note)",
    "wash":         "WPS vulnerability scanner",
    "msfconsole":   "Metasploit Framework",
    "netscanner":   "NetBIOS / network scanner  (replaces nbtscan on macOS)",
    "sslscan":      "SSL/TLS configuration tester",
}

# Tools that live in /usr/local/sbin on macOS (Homebrew aircrack-ng)
# Added to PATH search so the checker finds them correctly
_SBIN_EXTRA = "/usr/local/sbin"
if _SBIN_EXTRA not in os.environ.get("PATH", ""):
    os.environ["PATH"] = _SBIN_EXTRA + ":" + os.environ.get("PATH", "")

RISK = {
    "CRITICAL": "#ff4444",
    "HIGH":     "#ff8c00",
    "MEDIUM":   "#ffd700",
    "LOW":      "#32cd32",
    "INFO":     "#1e90ff",
    "UNKNOWN":  "#888888",
}

# ──────────────────────────── stylesheet ───────────────────────────────────────

DARK_QSS = """
QMainWindow, QWidget {
    background-color: #12121f;
    color: #dde1e7;
    font-family: 'JetBrains Mono', 'Consolas', 'Monaco', monospace;
    font-size: 13px;
}
QTabWidget::pane { border: 1px solid #1f2040; background: #1a1a2e; }
QTabBar::tab {
    background: #0e1a36; color: #8090b0;
    padding: 9px 22px; border: none; border-right: 1px solid #12121f;
}
QTabBar::tab:selected { background: #e94560; color: #fff; font-weight: bold; }
QTabBar::tab:hover:!selected { background: #1f2040; color: #fff; }
QPushButton {
    background: #0e1a36; color: #dde1e7;
    border: 1px solid #e94560; padding: 6px 18px;
    border-radius: 4px; font-weight: bold;
}
QPushButton:hover  { background: #e94560; color: #fff; }
QPushButton:pressed { background: #c73652; }
QPushButton:disabled { background: #222240; color: #555577; border-color: #333355; }
QPushButton[role="stop"]  { border-color: #ff4444; }
QPushButton[role="stop"]:hover  { background: #ff4444; }
QPushButton[role="go"]   { border-color: #32cd32; }
QPushButton[role="go"]:hover   { background: #32cd32; color: #000; }
QLineEdit, QComboBox, QSpinBox {
    background: #0e1a36; color: #dde1e7;
    border: 1px solid #1f2040; padding: 5px 8px; border-radius: 3px;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: #e94560; }
QComboBox::drop-down { border: none; background: #1f2040; width: 20px; }
QComboBox QAbstractItemView {
    background: #0e1a36; color: #dde1e7;
    selection-background-color: #e94560;
}
QTextEdit, QPlainTextEdit {
    background: #080813; color: #00ff9f;
    border: 1px solid #1f2040;
    font-family: 'JetBrains Mono','Consolas','Courier New',monospace;
    font-size: 12px;
}
QTableWidget {
    background: #0d1424; color: #dde1e7;
    gridline-color: #1a1a2e; border: 1px solid #1f2040;
    alternate-background-color: #111830;
}
QTableWidget::item:selected { background: #e94560; color: #fff; }
QHeaderView::section {
    background: #0e1a36; color: #e94560; padding: 6px;
    border: none; border-right: 1px solid #1a1a2e;
    font-weight: bold; font-size: 11px; text-transform: uppercase;
}
QGroupBox {
    border: 1px solid #1f2040; border-radius: 5px;
    margin-top: 14px; padding-top: 8px;
    color: #e94560; font-weight: bold;
}
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 5px; }
QCheckBox { color: #dde1e7; spacing: 6px; }
QCheckBox::indicator {
    width: 14px; height: 14px;
    border: 1px solid #e94560; border-radius: 2px; background: #0e1a36;
}
QCheckBox::indicator:checked { background: #e94560; }
QRadioButton { color: #dde1e7; spacing: 6px; }
QRadioButton::indicator {
    width: 14px; height: 14px;
    border: 1px solid #e94560; border-radius: 7px; background: #0e1a36;
}
QRadioButton::indicator:checked { background: #e94560; }
QProgressBar {
    border: 1px solid #0e1a36; border-radius: 3px;
    background: #080813; text-align: center; color: #fff; min-height: 16px;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #e94560,stop:1 #0e1a36);
    border-radius: 2px;
}
QScrollBar:vertical { background: #0d1424; width: 10px; border: none; }
QScrollBar::handle:vertical {
    background: #1f2040; border-radius: 5px; min-height: 24px;
}
QScrollBar::handle:vertical:hover { background: #e94560; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar:horizontal { background: #0d1424; height: 10px; border: none; }
QScrollBar::handle:horizontal { background: #1f2040; border-radius: 5px; }
QStatusBar { background: #0e1a36; color: #8090b0; border-top: 1px solid #e94560; }
QSplitter::handle { background: #1f2040; }
QTreeWidget {
    background: #0d1424; color: #dde1e7;
    border: 1px solid #1f2040; alternate-background-color: #111830;
}
QTreeWidget::item:selected { background: #e94560; }
QToolTip { background: #0e1a36; color: #dde1e7; border: 1px solid #e94560; padding: 4px; }
"""


# ──────────────────────────── helpers ──────────────────────────────────────────

def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None


def _hex_netmask_to_prefix(hex_mask: str) -> int:
    """Convert 0xffffff00 (macOS ifconfig) to prefix length integer."""
    return bin(int(hex_mask, 16)).count('1')


def _dotted_netmask_to_prefix(dotted: str) -> int:
    return sum(bin(int(x)).count('1') for x in dotted.split('.'))


def get_local_networks() -> list[dict]:
    """Return list of {iface, ip, cidr, gateway} dicts. macOS + Linux."""
    results = []

    # ── macOS: parse ifconfig output ─────────────────────────────────────────
    try:
        out = subprocess.check_output(["ifconfig"], text=True, timeout=5)
        current_iface = ""
        skip = {"lo0", "utun0", "utun1", "utun2", "utun3",
                "utun4", "utun5", "gif0", "stf0", "awdl0", "llw0"}
        for line in out.splitlines():
            # interface header: "en0: flags=..."
            m = re.match(r'^(\w[\w.]+):\s+flags=', line)
            if m:
                current_iface = m.group(1)
                continue
            # inet line: "  inet 192.168.86.42 netmask 0xffffff00 broadcast ..."
            m = re.match(
                r'\s+inet (\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)',
                line
            )
            if m and current_iface and current_iface not in skip:
                ip   = m.group(1)
                mask = m.group(2)
                if ip.startswith("127.") or ip.startswith("169.254."):
                    continue
                try:
                    prefix = (_hex_netmask_to_prefix(mask)
                              if mask.startswith("0x")
                              else _dotted_netmask_to_prefix(mask))
                    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
                    results.append({
                        "iface":   current_iface,
                        "ip":      ip,
                        "cidr":    str(net),
                        "gateway": _get_gateway(current_iface),
                    })
                except Exception:
                    pass
        if results:
            return results
    except Exception:
        pass

    # ── Linux fallback: ip -j addr ───────────────────────────────────────────
    try:
        out  = subprocess.check_output(["ip", "-j", "addr"], text=True, timeout=5)
        data = json.loads(out)
        for iface in data:
            name = iface.get("ifname", "")
            if name in ("lo",) or name.startswith("docker") or name.startswith("br-"):
                continue
            for addr in iface.get("addr_info", []):
                if addr.get("family") == "inet":
                    ip     = addr["local"]
                    prefix = addr["prefixlen"]
                    net    = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
                    results.append({
                        "iface":   name,
                        "ip":      ip,
                        "cidr":    str(net),
                        "gateway": _get_gateway(name),
                    })
    except Exception:
        pass

    return results


def _get_gateway(iface: str) -> str:
    # macOS: netstat -rn
    try:
        out = subprocess.check_output(["netstat", "-rn"], text=True, timeout=3)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 6 and parts[0] == "default" and parts[-1] == iface:
                gw = parts[1]
                # skip IPv6 link-locals
                if re.match(r'\d+\.\d+\.\d+\.\d+', gw):
                    return gw
    except Exception:
        pass
    # Linux fallback
    try:
        out = subprocess.check_output(
            ["ip", "route", "show", "dev", iface], text=True, timeout=3
        )
        m = re.search(r'default via (\S+)', out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return ""


def get_wifi_interfaces() -> list[str]:
    ifaces = []

    # macOS: use networksetup to list Wi-Fi interfaces
    try:
        out = subprocess.check_output(
            ["networksetup", "-listallhardwareports"],
            text=True, timeout=5
        )
        lines = out.splitlines()
        for i, line in enumerate(lines):
            if "Wi-Fi" in line or "AirPort" in line:
                # next non-blank line has "Device: enX"
                for j in range(i + 1, min(i + 4, len(lines))):
                    m = re.match(r'\s*Device:\s+(\w+)', lines[j])
                    if m:
                        ifaces.append(m.group(1))
                        break
    except Exception:
        pass

    # macOS fallback: any en* that ifconfig shows as IEEE 802.11
    if not ifaces:
        try:
            out = subprocess.check_output(
                ["ifconfig"], text=True, stderr=subprocess.DEVNULL, timeout=5
            )
            cur = ""
            for line in out.splitlines():
                m = re.match(r'^(en\d+):', line)
                if m:
                    cur = m.group(1)
                if cur and "802.11" in line:
                    ifaces.append(cur)
        except Exception:
            pass

    # Linux: iwconfig
    if not ifaces:
        try:
            out = subprocess.check_output(
                ["iwconfig"], text=True, stderr=subprocess.DEVNULL, timeout=5
            )
            for line in out.splitlines():
                if "IEEE 802.11" in line or "ESSID" in line:
                    m = re.match(r'^(\w+)', line)
                    if m:
                        ifaces.append(m.group(1))
        except Exception:
            pass

    # Linux /sys fallback
    if not ifaces:
        try:
            for path in Path("/sys/class/net").iterdir():
                if (path / "wireless").exists():
                    ifaces.append(path.name)
        except Exception:
            pass

    return list(dict.fromkeys(ifaces))


# ──────────────────────────── nmap XML parser ──────────────────────────────────

def parse_nmap_xml(xml_text: str) -> list[dict]:
    """Parse nmap -oX - output into a list of host dicts."""
    hosts = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return hosts

    for host in root.findall("host"):
        if host.find("status") is None:
            continue
        status = host.find("status").get("state", "unknown")

        ip, hostname, mac, vendor = "", "", "", ""
        for addr in host.findall("address"):
            atype = addr.get("addrtype")
            if atype == "ipv4":
                ip = addr.get("addr", "")
            elif atype == "mac":
                mac    = addr.get("addr", "")
                vendor = addr.get("vendor", "")

        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name", "")

        os_guess, os_acc = "", ""
        osm = host.find("os/osmatch")
        if osm is not None:
            os_guess = osm.get("name", "")
            os_acc   = osm.get("accuracy", "")

        ports = []
        for port in host.findall("ports/port"):
            state  = port.find("state")
            svc    = port.find("service")
            script_out = []
            for sc in port.findall("script"):
                script_out.append(f"[{sc.get('id')}] {sc.get('output','')}")
            ports.append({
                "portid":   port.get("portid"),
                "protocol": port.get("protocol"),
                "state":    state.get("state")    if state  is not None else "",
                "reason":   state.get("reason")   if state  is not None else "",
                "service":  svc.get("name","")    if svc    is not None else "",
                "product":  svc.get("product","") if svc    is not None else "",
                "version":  svc.get("version","") if svc    is not None else "",
                "extrainfo":svc.get("extrainfo","") if svc  is not None else "",
                "tunnel":   svc.get("tunnel","")  if svc    is not None else "",
                "scripts":  script_out,
            })

        # host-level scripts (e.g. vuln results)
        host_scripts = []
        for sc in host.findall("hostscript/script"):
            host_scripts.append({
                "id":     sc.get("id",""),
                "output": sc.get("output",""),
            })

        hosts.append({
            "ip":          ip,
            "hostname":    hostname,
            "mac":         mac,
            "vendor":      vendor,
            "status":      status,
            "os":          os_guess,
            "os_accuracy": os_acc,
            "ports":       ports,
            "host_scripts": host_scripts,
        })
    return hosts


# ──────────────────────────── sudo session (password cache) ───────────────────

class SudoSession:
    """Holds the sudo password for the app lifetime. Ask once, reuse always."""
    _password: str = ""
    _verified: bool = False

    @classmethod
    def password(cls) -> str:
        return cls._password

    @classmethod
    def is_root(cls) -> bool:
        return os.geteuid() == 0

    @classmethod
    def prompt(cls, parent=None) -> bool:
        """Show password dialog if needed. Returns True when ready to sudo."""
        if cls.is_root() or cls._verified:
            return True
        from PyQt6.QtWidgets import QInputDialog, QLineEdit
        pwd, ok = QInputDialog.getText(
            parent, "Administrator Password Required",
            "Most scans need root/sudo.\n\nEnter your macOS password:",
            QLineEdit.EchoMode.Password,
        )
        if not ok or not pwd:
            return False
        # Quick verify
        result = subprocess.run(
            ["sudo", "-S", "-k", "true"],
            input=pwd + "\n", capture_output=True, text=True, timeout=5
        )
        if result.returncode != 0:
            from PyQt6.QtWidgets import QMessageBox
            QMessageBox.warning(parent, "Wrong Password",
                                "Incorrect password — try again.")
            return False
        cls._password = pwd
        cls._verified = True
        return True

    @classmethod
    def reset(cls):
        cls._password = ""
        cls._verified = False


# ──────────────────────────── worker thread ────────────────────────────────────

class ScanWorker(QThread):
    line_out  = pyqtSignal(str)
    finished  = pyqtSignal(int, str)   # returncode, full output
    error_sig = pyqtSignal(str)

    def __init__(self, cmd: list, use_sudo: bool = False):
        super().__init__()
        self._base_cmd  = cmd
        self._use_sudo  = use_sudo
        self._proc      = None
        self._cancelled = False
        self._buf: list[str] = []

    def run(self):
        # Build final command
        if self._use_sudo and not SudoSession.is_root():
            cmd   = ["sudo", "-S"] + self._base_cmd
            stdin = (SudoSession.password() + "\n").encode()
        else:
            cmd   = self._base_cmd
            stdin = None

        try:
            self._proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE  if stdin else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,             # unbuffered — get output immediately
            )
            # Write password to stdin then close it
            if stdin:
                self._proc.stdin.write(stdin)
                self._proc.stdin.close()

            # Read byte-by-byte to avoid pipe buffering delays
            buf = b""
            while True:
                if self._cancelled:
                    break
                ch = self._proc.stdout.read(1)
                if not ch:
                    break
                if ch == b"\n":
                    line = buf.decode("utf-8", errors="replace").rstrip("\r")
                    buf  = b""
                    self._buf.append(line)
                    self.line_out.emit(line)
                else:
                    buf += ch
            # flush any partial last line
            if buf:
                line = buf.decode("utf-8", errors="replace")
                self._buf.append(line)
                self.line_out.emit(line)

            self._proc.stdout.close()
            rc = self._proc.wait()
            self.finished.emit(rc, "\n".join(self._buf))
        except FileNotFoundError:
            t = cmd[0]
            msg = f"[!] Tool not found: {t}  →  install it first."
            self.error_sig.emit(msg)
            self.finished.emit(-1, "")
        except Exception as exc:
            self.error_sig.emit(str(exc))
            self.finished.emit(-1, "")

    def cancel(self):
        self._cancelled = True
        if self._proc:
            try:
                self._proc.terminate()
            except Exception:
                pass


# ──────────────────────────── reusable widgets ─────────────────────────────────

class TerminalOutput(QTextEdit):
    """Scrolling terminal-style log output."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.document().setMaximumBlockCount(10000)

    def append_line(self, text: str, color: Optional[str] = None):
        cursor = self.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        fmt = QTextCharFormat()
        if color:
            fmt.setForeground(QColor(color))
        else:
            # auto-color by content
            lo = text.lower()
            if any(k in lo for k in ("error","fail","critical","exploit")):
                fmt.setForeground(QColor("#ff4444"))
            elif any(k in lo for k in ("warning","warn","medium")):
                fmt.setForeground(QColor("#ffd700"))
            elif any(k in lo for k in ("open","found","success","up")):
                fmt.setForeground(QColor("#32cd32"))
            elif text.startswith("[*]") or text.startswith("Starting"):
                fmt.setForeground(QColor("#1e90ff"))
            else:
                fmt.setForeground(QColor("#00ff9f"))
        cursor.insertText(text + "\n", fmt)
        self.setTextCursor(cursor)
        self.ensureCursorVisible()

    def clear_log(self):
        self.clear()


def make_label(text: str, bold: bool = False, color: str = "") -> QLabel:
    lbl = QLabel(text)
    if bold:
        f = lbl.font(); f.setBold(True); lbl.setFont(f)
    if color:
        lbl.setStyleSheet(f"color: {color};")
    return lbl


def make_table(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    t.horizontalHeader().setStretchLastSection(True)
    t.verticalHeader().setVisible(False)
    t.setAlternatingRowColors(True)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    return t


def add_table_row(table: QTableWidget, values: list, color: str = ""):
    row = table.rowCount()
    table.insertRow(row)
    for col, val in enumerate(values):
        item = QTableWidgetItem(str(val))
        if color:
            item.setForeground(QColor(color))
        table.setItem(row, col, item)
    return row


# ──────────────────────────── DASHBOARD TAB ────────────────────────────────────

class DashboardTab(QWidget):
    request_switch = pyqtSignal(int)   # switch to tab index

    def __init__(self, parent=None):
        super().__init__(parent)
        self._nets: list[dict] = []
        self._build_ui()
        self._refresh_network_info()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setSpacing(12)

        # ── header
        hdr = QHBoxLayout()
        title = QLabel("SecStack  Network Auditor")
        title.setStyleSheet("color:#e94560;font-size:22px;font-weight:bold;")
        sub = QLabel(f"v{APP_VERSION}  ·  Harden • Discover • Audit • Report")
        sub.setStyleSheet("color:#8090b0;font-size:12px;")
        hdr.addWidget(title)
        hdr.addStretch()
        hdr.addWidget(sub)
        root.addLayout(hdr)

        # ── tool status
        tool_grp = QGroupBox("Installed Tools")
        tgrid = QGridLayout(tool_grp)
        self._tool_labels: dict[str, QLabel] = {}
        for idx, (name, desc) in enumerate(TOOLS.items()):
            lbl_name = QLabel(name)
            lbl_name.setStyleSheet("font-weight:bold;")
            lbl_status = QLabel("checking…")
            lbl_desc = QLabel(desc)
            lbl_desc.setStyleSheet("color:#8090b0;font-size:11px;")
            tgrid.addWidget(lbl_name,   idx, 0)
            tgrid.addWidget(lbl_status, idx, 1)
            tgrid.addWidget(lbl_desc,   idx, 2)
            self._tool_labels[name] = lbl_status
        QTimer.singleShot(100, self._check_tools)
        root.addWidget(tool_grp)

        # ── network overview
        net_grp = QGroupBox("Local Network")
        ngrid = QGridLayout(net_grp)
        self._net_combo = QComboBox()
        self._net_combo.setMinimumWidth(200)
        self._lbl_ip    = QLabel("—")
        self._lbl_gw    = QLabel("—")
        self._lbl_cidr  = QLabel("—")
        self._lbl_iface = QLabel("—")
        ngrid.addWidget(QLabel("Interface:"), 0, 0)
        ngrid.addWidget(self._net_combo,      0, 1)
        ngrid.addWidget(QLabel("Local IP:"),  1, 0)
        ngrid.addWidget(self._lbl_ip,         1, 1)
        ngrid.addWidget(QLabel("Gateway:"),   2, 0)
        ngrid.addWidget(self._lbl_gw,         2, 1)
        ngrid.addWidget(QLabel("Subnet:"),    3, 0)
        ngrid.addWidget(self._lbl_cidr,       3, 1)
        self._net_combo.currentIndexChanged.connect(self._on_net_changed)
        btn_refresh = QPushButton("Refresh")
        btn_refresh.clicked.connect(self._refresh_network_info)
        ngrid.addWidget(btn_refresh, 4, 0, 1, 2)
        root.addWidget(net_grp)

        # ── quick actions
        qa_grp = QGroupBox("Quick Actions")
        qa_layout = QGridLayout(qa_grp)
        btns = [
            ("Host Discovery",    "Find all live hosts on the subnet",   1),
            ("Port Scanner",      "Scan ports on discovered hosts",       2),
            ("Service Inspector", "Fingerprint services & OS",            3),
            ("Vuln Scanner",      "Run NSE vuln scripts + Nikto",         4),
            ("WiFi Audit",        "Scan WiFi networks & WPS",             5),
            ("Reports",           "View findings & export",               6),
        ]
        for i, (label, tip, tab_idx) in enumerate(btns):
            btn = QPushButton(label)
            btn.setToolTip(tip)
            btn.setMinimumHeight(40)
            btn.clicked.connect(lambda _, t=tab_idx: self.request_switch.emit(t))
            qa_layout.addWidget(btn, i // 3, i % 3)
        root.addWidget(qa_grp)

        root.addStretch()

    def _check_tools(self):
        for name, lbl in self._tool_labels.items():
            ok = tool_exists(name)
            lbl.setText("✔  installed" if ok else "✘  missing")
            lbl.setStyleSheet(f"color:{'#32cd32' if ok else '#ff4444'};font-weight:bold;")

    def _refresh_network_info(self):
        self._nets = get_local_networks()
        self._net_combo.blockSignals(True)
        self._net_combo.clear()
        for n in self._nets:
            self._net_combo.addItem(f"{n['iface']}  ({n['ip']})")
        self._net_combo.blockSignals(False)
        if self._nets:
            self._on_net_changed(0)

    def _on_net_changed(self, idx: int):
        if 0 <= idx < len(self._nets):
            n = self._nets[idx]
            self._lbl_ip.setText(n["ip"])
            self._lbl_gw.setText(n["gateway"] or "unknown")
            self._lbl_cidr.setText(n["cidr"])
            self._lbl_iface.setText(n["iface"])

    def current_network(self) -> Optional[dict]:
        idx = self._net_combo.currentIndex()
        return self._nets[idx] if 0 <= idx < len(self._nets) else None


# ──────────────────────────── HOST DISCOVERY TAB ──────────────────────────────

class HostDiscoveryTab(QWidget):
    hosts_found = pyqtSignal(list)   # emits list of IP strings

    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker: Optional[ScanWorker] = None
        self._discovered: list[dict] = []
        self._iface: str = ""
        self._pending_ip: str = ""
        self._pending_hostname: str = ""
        self._pending_mac: str = ""
        self._pending_vendor: str = ""
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)

        # ── controls
        ctrl = QGroupBox("Discovery Options")
        cform = QGridLayout(ctrl)

        cform.addWidget(QLabel("Target / Subnet:"), 0, 0)
        self._target = QLineEdit()
        self._target.setPlaceholderText("e.g.  192.168.1.0/24  or  192.168.1.1-254")
        cform.addWidget(self._target, 0, 1, 1, 3)

        cform.addWidget(QLabel("Method:"), 1, 0)
        self._method = QComboBox()
        self._method.addItems([
            "ARP Scan  (arp-scan, fastest)",
            "Nmap ARP Ping  (nmap -sn -PR)",
            "Nmap Ping Sweep  (nmap -sn -PE)",
            "Netdiscover  (passive ARP)",
            "Nmap SYN Ping  (nmap -sn -PS)",
            "Nmap All Probes  (nmap -sn -PE -PP -PS -PA)",
        ])
        cform.addWidget(self._method, 1, 1, 1, 3)

        cform.addWidget(QLabel("Timing:"), 2, 0)
        self._timing = QComboBox()
        self._timing.addItems(["T1 – Sneaky", "T2 – Polite", "T3 – Normal",
                                "T4 – Aggressive", "T5 – Insane"])
        self._timing.setCurrentIndex(2)
        cform.addWidget(self._timing, 2, 1)

        self._chk_resolve = QCheckBox("Resolve hostnames (--resolve-all)")
        self._chk_resolve.setChecked(True)
        cform.addWidget(self._chk_resolve, 2, 2)

        self._chk_vendor = QCheckBox("MAC vendor lookup")
        self._chk_vendor.setChecked(True)
        cform.addWidget(self._chk_vendor, 2, 3)

        btn_row = QHBoxLayout()
        self._btn_scan = QPushButton("Start Discovery")
        self._btn_scan.setProperty("role", "go")
        self._btn_stop = QPushButton("Stop")
        self._btn_stop.setProperty("role", "stop")
        self._btn_stop.setEnabled(False)
        self._btn_clear = QPushButton("Clear Results")
        btn_row.addWidget(self._btn_scan)
        btn_row.addWidget(self._btn_stop)
        btn_row.addWidget(self._btn_clear)
        btn_row.addStretch()
        self._lbl_count = QLabel("No results yet")
        self._lbl_count.setStyleSheet("color:#8090b0;")
        btn_row.addWidget(self._lbl_count)
        cform.addLayout(btn_row, 3, 0, 1, 4)

        root.addWidget(ctrl)

        # ── results
        split = QSplitter(Qt.Orientation.Vertical)

        self._table = make_table(["IP Address", "Hostname", "MAC Address",
                                   "Vendor", "Latency", "Status"])
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._ctx_menu)
        split.addWidget(self._table)

        self._log = TerminalOutput()
        self._log.setMaximumHeight(200)
        split.addWidget(self._log)
        split.setSizes([400, 200])

        root.addWidget(split)

        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setVisible(False)
        root.addWidget(self._progress)

        self._btn_scan.clicked.connect(self._start)
        self._btn_stop.clicked.connect(self._stop)
        self._btn_clear.clicked.connect(self._clear)

    def set_target(self, cidr: str):
        self._target.setText(cidr)

    def set_iface(self, iface: str):
        self._iface = iface

    def _build_cmd(self) -> tuple[list, bool]:
        target = self._target.text().strip()
        method = self._method.currentIndex()
        t_flag = f"-T{self._timing.currentIndex() + 1}"

        if method == 0:   # arp-scan — MUST have -I <iface> on macOS
            iface = self._iface or self._detect_iface()
            cmd = ["arp-scan"]
            if iface:
                cmd += ["-I", iface]
            cmd.append(target if target else "--localnet")
            if self._chk_vendor.isChecked():
                cmd += ["--retry=2"]
            return cmd, True

        if method == 3:   # netdiscover
            cmd = ["netdiscover", "-r", target or "192.168.1.0/24", "-P"]
            return cmd, True

        # nmap variants
        flags = {1: ["-sn", "-PR"], 2: ["-sn", "-PE"],
                 4: ["-sn", "-PS22,80,443,3389"],
                 5: ["-sn", "-PE", "-PP", "-PS22,80,443", "-PA80,443"]}
        base = flags.get(method, ["-sn"])

        cmd = ["nmap"] + base + [t_flag, "-v"]   # -v enables live "Host is up" lines
        if self._chk_resolve.isChecked():
            cmd += ["--resolve-all"]
        cmd += ["-oX", "-"]
        cmd.append(target if target else "192.168.1.0/24")
        return cmd, True

    def _detect_iface(self) -> str:
        """Auto-detect the first non-loopback interface with an IPv4 address."""
        nets = get_local_networks()
        return nets[0]["iface"] if nets else ""

    def _start(self):
        if not self._target.text().strip():
            QMessageBox.warning(self, "No Target",
                                "Enter a subnet or IP range to scan.")
            return
        cmd, sudo = self._build_cmd()
        if sudo and not SudoSession.prompt(self):
            return
        self._log.append_line(f"[*] Running: {' '.join(cmd)}", "#1e90ff")
        self._progress.setVisible(True)
        self._btn_scan.setEnabled(False)
        self._btn_stop.setEnabled(True)
        self._xml_buf: list[str] = []
        self._in_xml = False

        self._worker = ScanWorker(cmd, use_sudo=sudo)
        self._worker.line_out.connect(self._on_line)
        self._worker.finished.connect(self._on_done)
        self._worker.error_sig.connect(lambda m: self._log.append_line(m))
        self._worker.start()

    def _on_line(self, line: str):
        self._log.append_line(line)

        # XML buffer (nmap -oX -)
        if "<?xml" in line or "<nmaprun" in line:
            self._in_xml = True
        if self._in_xml:
            self._xml_buf.append(line)

        # ── Live parsing (non-XML output) ──────────────────────────────────

        # arp-scan: "192.168.1.1    aa:bb:cc:dd:ee:ff    Vendor Name"
        m = re.match(r'(\d+\.\d+\.\d+\.\d+)\s+([\da-fA-F:]{17})\s+(.*)', line)
        if m and not self._in_xml:
            self._add_host(m.group(1), "", m.group(2), m.group(3).strip(), "")
            return

        # nmap -v: "Nmap scan report for hostname (192.168.x.x)"
        #       or "Nmap scan report for 192.168.x.x"
        m = re.match(r'Nmap scan report for (?:(\S+) \()?(\d+\.\d+\.\d+\.\d+)\)?', line)
        if m:
            self._pending_ip       = m.group(2)
            self._pending_hostname = m.group(1) or ""
            self._pending_mac      = ""
            self._pending_vendor   = ""
            return

        # nmap -v: "Host is up (0.0023s latency)."
        if self._pending_ip and "Host is up" in line:
            lat_m = re.search(r'\(([\d.]+s)\s+latency\)', line)
            lat   = lat_m.group(1) if lat_m else ""
            self._add_host(self._pending_ip, self._pending_hostname,
                           self._pending_mac, self._pending_vendor, lat)
            self._pending_ip = ""
            return

        # nmap: "MAC Address: AA:BB:CC:DD:EE:FF (Vendor)"
        m = re.match(r'MAC Address:\s+([\dA-Fa-f:]{17})\s*(?:\((.+)\))?', line)
        if m and self._pending_ip:
            self._pending_mac    = m.group(1)
            self._pending_vendor = m.group(2) or ""

    def _on_done(self, rc: int, full: str):
        self._progress.setVisible(False)
        self._btn_scan.setEnabled(True)
        self._btn_stop.setEnabled(False)
        if self._in_xml:
            xml_text = "\n".join(self._xml_buf)
            for h in parse_nmap_xml(xml_text):
                if h["status"] == "up":
                    self._add_host(h["ip"], h["hostname"],
                                   h["mac"], h["vendor"], "")
        ips = [self._table.item(r, 0).text()
               for r in range(self._table.rowCount())]
        self._lbl_count.setText(f"{len(ips)} host(s) discovered")
        self._log.append_line(
            f"[+] Discovery complete – {len(ips)} hosts found (rc={rc})", "#32cd32"
        )
        self.hosts_found.emit(ips)

    def _add_host(self, ip, hostname, mac, vendor, latency):
        # deduplicate
        for r in range(self._table.rowCount()):
            if self._table.item(r, 0).text() == ip:
                return
        add_table_row(self._table, [ip, hostname, mac, vendor, latency, "UP"],
                      color="#32cd32")
        self._discovered.append({"ip": ip, "hostname": hostname,
                                  "mac": mac, "vendor": vendor})

    def _stop(self):
        if self._worker:
            self._worker.cancel()
        self._progress.setVisible(False)
        self._btn_scan.setEnabled(True)
        self._btn_stop.setEnabled(False)

    def _clear(self):
        self._table.setRowCount(0)
        self._log.clear_log()
        self._discovered.clear()
        self._lbl_count.setText("No results yet")

    def _ctx_menu(self, pos):
        row = self._table.currentRow()
        if row < 0:
            return
        ip = self._table.item(row, 0).text()
        menu = QMenu(self)
        menu.addAction(f"Copy IP  ({ip})",
                       lambda: QApplication.clipboard().setText(ip))
        menu.addAction("Send to Port Scanner",
                       lambda: self.parent() and
                       self.parent().send_to_port_scanner(ip))
        menu.addAction("Send to Service Inspector",
                       lambda: self.parent() and
                       self.parent().send_to_service(ip))
        menu.exec(self._table.viewport().mapToGlobal(pos))

    def get_hosts(self) -> list[str]:
        return [self._table.item(r, 0).text()
                for r in range(self._table.rowCount())]


# ──────────────────────────── PORT SCANNER TAB ────────────────────────────────

class PortScannerTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker: Optional[ScanWorker] = None
        self._xml_buf: list[str] = []
        self._in_xml = False
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)

        # ── controls
        ctrl = QGroupBox("Scan Configuration")
        form = QGridLayout(ctrl)

        form.addWidget(QLabel("Target(s):"), 0, 0)
        self._target = QLineEdit()
        self._target.setPlaceholderText("IP, range, CIDR  e.g. 192.168.1.0/24 or 192.168.1.5")
        form.addWidget(self._target, 0, 1, 1, 5)

        form.addWidget(QLabel("Scanner:"), 1, 0)
        self._scanner = QComboBox()
        self._scanner.addItems(["Nmap (structured + accurate)",
                                 "Masscan (high-speed, noisy)"])
        form.addWidget(self._scanner, 1, 1, 1, 2)
        self._scanner.currentIndexChanged.connect(self._on_scanner_change)

        form.addWidget(QLabel("Profile:"), 2, 0)
        self._profile = QComboBox()
        self._profile.addItems([
            "Quick  – top 100 TCP",
            "Standard  – top 1000 TCP",
            "Full  – all 65535 TCP",
            "UDP top 200",
            "SYN Stealth  – top 1000",
            "Custom ports",
        ])
        form.addWidget(self._profile, 2, 1, 1, 2)
        self._profile.currentIndexChanged.connect(self._on_profile_change)

        form.addWidget(QLabel("Custom ports:"), 3, 0)
        self._custom_ports = QLineEdit()
        self._custom_ports.setPlaceholderText("e.g.  22,80,443,8080-8090")
        self._custom_ports.setEnabled(False)
        form.addWidget(self._custom_ports, 3, 1, 1, 2)

        form.addWidget(QLabel("Timing:"), 2, 3)
        self._timing = QComboBox()
        self._timing.addItems(["T1","T2","T3","T4","T5"])
        self._timing.setCurrentIndex(3)
        form.addWidget(self._timing, 2, 4)

        form.addWidget(QLabel("Max rate:"), 3, 3)
        self._rate = QSpinBox()
        self._rate.setRange(10, 1000000)
        self._rate.setValue(1000)
        self._rate.setSuffix(" pkt/s")
        self._rate_lbl = QLabel("(masscan only)")
        self._rate_lbl.setStyleSheet("color:#8090b0;font-size:11px;")
        form.addWidget(self._rate, 3, 4)
        form.addWidget(self._rate_lbl, 3, 5)

        # nmap extra options
        opts = QHBoxLayout()
        self._chk_sv   = QCheckBox("-sV  service version")
        self._chk_sv.setChecked(True)
        self._chk_sc   = QCheckBox("-sC  default scripts")
        self._chk_os   = QCheckBox("-O  OS detect")
        self._chk_os.setChecked(True)
        self._chk_verb = QCheckBox("-v  verbose")
        for w in (self._chk_sv, self._chk_sc, self._chk_os, self._chk_verb):
            opts.addWidget(w)
        opts.addStretch()
        form.addLayout(opts, 4, 0, 1, 6)

        btn_row = QHBoxLayout()
        self._btn_scan = QPushButton("Start Scan")
        self._btn_scan.setProperty("role", "go")
        self._btn_stop = QPushButton("Stop")
        self._btn_stop.setProperty("role", "stop")
        self._btn_stop.setEnabled(False)
        self._btn_clear = QPushButton("Clear")
        btn_row.addWidget(self._btn_scan)
        btn_row.addWidget(self._btn_stop)
        btn_row.addWidget(self._btn_clear)
        btn_row.addStretch()
        self._lbl_status = QLabel("")
        self._lbl_status.setStyleSheet("color:#8090b0;")
        btn_row.addWidget(self._lbl_status)
        form.addLayout(btn_row, 5, 0, 1, 6)

        root.addWidget(ctrl)

        split = QSplitter(Qt.Orientation.Vertical)

        self._table = make_table(["Host", "Port", "Proto", "State",
                                   "Service", "Version", "Info"])
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._ctx_menu)
        split.addWidget(self._table)

        self._log = TerminalOutput()
        self._log.setMaximumHeight(220)
        split.addWidget(self._log)
        split.setSizes([450, 220])
        root.addWidget(split)

        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setVisible(False)
        root.addWidget(self._progress)

        self._btn_scan.clicked.connect(self._start)
        self._btn_stop.clicked.connect(self._stop)
        self._btn_clear.clicked.connect(self._clear)

    def set_target(self, ip: str):
        self._target.setText(ip)

    def _on_scanner_change(self, idx):
        is_masscan = idx == 1
        self._chk_sv.setEnabled(not is_masscan)
        self._chk_sc.setEnabled(not is_masscan)
        self._chk_os.setEnabled(not is_masscan)
        self._rate.setEnabled(is_masscan)

    def _on_profile_change(self, idx):
        self._custom_ports.setEnabled(idx == 5)

    def _build_nmap_cmd(self) -> list:
        target = self._target.text().strip()
        profile = self._profile.currentIndex()
        timing  = f"-T{self._timing.currentIndex() + 1}"

        ports_map = {
            0: "--top-ports 100",
            1: "--top-ports 1000",
            2: "-p-",
            3: "-sU --top-ports 200",
            4: "-sS --top-ports 1000",
            5: f"-p {self._custom_ports.text().strip() or '1-1024'}",
        }
        port_arg = ports_map[profile]

        cmd = ["nmap"] + port_arg.split()
        if profile != 3:
            cmd += ["-sT" if os.geteuid() != 0 else "-sS"]
        cmd.append(timing)
        if self._chk_sv.isChecked():
            cmd += ["-sV", "--version-intensity", "5"]
        if self._chk_sc.isChecked():
            cmd.append("-sC")
        if self._chk_os.isChecked():
            cmd.append("-O")
        if self._chk_verb.isChecked():
            cmd.append("-v")
        cmd += ["-oX", "-", target]
        return cmd

    def _build_masscan_cmd(self) -> list:
        target = self._target.text().strip()
        profile = self._profile.currentIndex()
        ports_map = {
            0: "0-1023", 1: "0-9999", 2: "0-65535",
            3: "0-1023", 4: "0-9999",
            5: self._custom_ports.text().strip() or "0-1023",
        }
        cmd = [
            "masscan", target,
            "-p", ports_map[profile],
            "--rate", str(self._rate.value()),
            "--output-format", "list",
        ]
        return cmd

    def _start(self):
        if not self._target.text().strip():
            QMessageBox.warning(self, "No Target", "Enter a target first.")
            return
        if not SudoSession.prompt(self):
            return
        is_masscan = self._scanner.currentIndex() == 1
        cmd = self._build_masscan_cmd() if is_masscan else self._build_nmap_cmd()
        self._log.append_line(f"[*] {' '.join(cmd)}", "#1e90ff")
        self._xml_buf.clear()
        self._in_xml = False
        self._progress.setVisible(True)
        self._btn_scan.setEnabled(False)
        self._btn_stop.setEnabled(True)
        self._lbl_status.setText("Scanning…")

        self._worker = ScanWorker(cmd, use_sudo=True)
        self._worker.line_out.connect(self._on_line)
        self._worker.finished.connect(self._on_done)
        self._worker.error_sig.connect(lambda m: self._log.append_line(m))
        self._worker.start()

    def _on_line(self, line: str):
        self._log.append_line(line)
        if "<?xml" in line or "<nmaprun" in line:
            self._in_xml = True
        if self._in_xml:
            self._xml_buf.append(line)
        # masscan list output: "open tcp 80 192.168.1.1 …"
        m = re.match(r'open\s+(\w+)\s+(\d+)\s+(\d+\.\d+\.\d+\.\d+)', line)
        if m:
            add_table_row(self._table,
                          [m.group(3), m.group(2), m.group(1), "open", "", "", ""],
                          color="#32cd32")

    def _on_done(self, rc: int, full: str):
        self._progress.setVisible(False)
        self._btn_scan.setEnabled(True)
        self._btn_stop.setEnabled(False)
        if self._in_xml:
            xml_text = "\n".join(self._xml_buf)
            for host in parse_nmap_xml(xml_text):
                for port in host["ports"]:
                    color = "#32cd32" if port["state"] == "open" else "#888888"
                    add_table_row(self._table, [
                        host["ip"], port["portid"], port["protocol"],
                        port["state"],
                        port["service"],
                        f"{port['product']} {port['version']}".strip(),
                        port["extrainfo"],
                    ], color=color)
        count = self._table.rowCount()
        self._lbl_status.setText(f"{count} result(s)")
        self._log.append_line(f"[+] Scan complete – {count} entries (rc={rc})", "#32cd32")

    def _stop(self):
        if self._worker:
            self._worker.cancel()
        self._progress.setVisible(False)
        self._btn_scan.setEnabled(True)
        self._btn_stop.setEnabled(False)
        self._lbl_status.setText("Stopped")

    def _clear(self):
        self._table.setRowCount(0)
        self._log.clear_log()
        self._lbl_status.setText("")

    def _ctx_menu(self, pos):
        row = self._table.currentRow()
        if row < 0:
            return
        ip   = self._table.item(row, 0).text()
        port = self._table.item(row, 1).text()
        svc  = self._table.item(row, 4).text()
        menu = QMenu(self)
        menu.addAction(f"Copy  {ip}:{port}",
                       lambda: QApplication.clipboard().setText(f"{ip}:{port}"))
        menu.addAction("Scan service detail →  Service Inspector",
                       lambda: self.parent() and
                       self.parent().send_to_service(ip))
        if svc in ("http", "https", "http-proxy", "http-alt"):
            menu.addAction("Run Nikto on this port →  Vuln Scanner",
                           lambda: self.parent() and
                           self.parent().send_to_nikto(ip, port))
        menu.exec(self._table.viewport().mapToGlobal(pos))


# ──────────────────────────── SERVICE INSPECTOR TAB ───────────────────────────

class ServiceInspectorTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker: Optional[ScanWorker] = None
        self._xml_buf: list[str] = []
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)

        ctrl = QGroupBox("Service & OS Fingerprinting")
        form = QGridLayout(ctrl)

        form.addWidget(QLabel("Target(s):"), 0, 0)
        self._target = QLineEdit()
        self._target.setPlaceholderText("IP or range")
        form.addWidget(self._target, 0, 1, 1, 4)

        form.addWidget(QLabel("Ports:"), 1, 0)
        self._ports = QLineEdit()
        self._ports.setText("1-1024,3306,5432,6379,27017,8080-8090")
        form.addWidget(self._ports, 1, 1, 1, 4)

        opts = QHBoxLayout()
        self._chk_sv   = QCheckBox("-sV intense"); self._chk_sv.setChecked(True)
        self._chk_os   = QCheckBox("-O OS detect"); self._chk_os.setChecked(True)
        self._chk_sc   = QCheckBox("-sC scripts"); self._chk_sc.setChecked(True)
        self._chk_A    = QCheckBox("-A all");
        self._chk_A.setToolTip("Equivalent to -sV -O -sC --traceroute")
        self._chk_trc  = QCheckBox("--traceroute")
        for w in (self._chk_sv, self._chk_os, self._chk_sc, self._chk_A, self._chk_trc):
            opts.addWidget(w)
        opts.addStretch()
        form.addLayout(opts, 2, 0, 1, 5)

        form.addWidget(QLabel("Script category:"), 3, 0)
        self._script_cat = QComboBox()
        self._script_cat.addItems([
            "default  (safe+informative)",
            "banner  (grab banners)",
            "auth  (authentication info)",
            "discovery  (enumerate info)",
            "safe  (no side effects)",
        ])
        form.addWidget(self._script_cat, 3, 1, 1, 2)

        form.addWidget(QLabel("Timing:"), 3, 3)
        self._timing = QComboBox()
        self._timing.addItems(["T1","T2","T3","T4","T5"])
        self._timing.setCurrentIndex(3)
        form.addWidget(self._timing, 3, 4)

        btn_row = QHBoxLayout()
        self._btn_run  = QPushButton("Run Inspector")
        self._btn_run.setProperty("role", "go")
        self._btn_stop = QPushButton("Stop")
        self._btn_stop.setProperty("role", "stop")
        self._btn_stop.setEnabled(False)
        self._btn_clear = QPushButton("Clear")
        btn_row.addWidget(self._btn_run)
        btn_row.addWidget(self._btn_stop)
        btn_row.addWidget(self._btn_clear)
        btn_row.addStretch()
        form.addLayout(btn_row, 4, 0, 1, 5)

        root.addWidget(ctrl)

        split = QSplitter(Qt.Orientation.Vertical)

        self._tree = QTreeWidget()
        self._tree.setHeaderLabels(["Host / Port", "Service / Detail", "Version", "Notes"])
        self._tree.header().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self._tree.header().setStretchLastSection(True)
        self._tree.setAlternatingRowColors(True)
        split.addWidget(self._tree)

        self._log = TerminalOutput()
        self._log.setMaximumHeight(200)
        split.addWidget(self._log)
        split.setSizes([450, 200])
        root.addWidget(split)

        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setVisible(False)
        root.addWidget(self._progress)

        self._btn_run.clicked.connect(self._start)
        self._btn_stop.clicked.connect(self._stop)
        self._btn_clear.clicked.connect(self._clear)

    def set_target(self, ip: str):
        self._target.setText(ip)

    def _start(self):
        target = self._target.text().strip()
        if not target:
            QMessageBox.warning(self, "No Target", "Enter a target IP.")
            return
        if not SudoSession.prompt(self):
            return

        cat_map = {0: "default", 1: "banner", 2: "auth",
                   3: "discovery", 4: "safe"}
        cat = cat_map[self._script_cat.currentIndex()]
        timing = f"-T{self._timing.currentIndex() + 1}"
        ports  = self._ports.text().strip() or "1-1024"

        cmd = ["nmap", "-p", ports, timing]
        if self._chk_A.isChecked():
            cmd.append("-A")
        else:
            if self._chk_sv.isChecked():
                cmd += ["-sV", "--version-intensity", "9"]
            if self._chk_os.isChecked():
                cmd.append("-O")
            if self._chk_sc.isChecked():
                cmd += [f"--script={cat}"]
        if self._chk_trc.isChecked():
            cmd.append("--traceroute")
        cmd += ["-oX", "-", target]

        self._log.append_line(f"[*] {' '.join(cmd)}", "#1e90ff")
        self._xml_buf.clear()
        self._in_xml = False
        self._progress.setVisible(True)
        self._btn_run.setEnabled(False)
        self._btn_stop.setEnabled(True)

        self._worker = ScanWorker(cmd, use_sudo=True)
        self._worker.line_out.connect(self._on_line)
        self._worker.finished.connect(self._on_done)
        self._worker.error_sig.connect(lambda m: self._log.append_line(m))
        self._worker.start()

    def _on_line(self, line: str):
        self._log.append_line(line)
        if "<?xml" in line or "<nmaprun" in line:
            self._in_xml = True
        if self._in_xml:
            self._xml_buf.append(line)

    def _on_done(self, rc: int, full: str):
        self._progress.setVisible(False)
        self._btn_run.setEnabled(True)
        self._btn_stop.setEnabled(False)
        xml_text = "\n".join(self._xml_buf)
        for host in parse_nmap_xml(xml_text):
            host_item = QTreeWidgetItem(self._tree)
            os_str = f"  [{host['os']} {host['os_accuracy']}%]" if host["os"] else ""
            host_item.setText(0, host["ip"])
            host_item.setText(1, host["hostname"] or "")
            host_item.setText(2, host["vendor"] or "")
            host_item.setText(3, f"MAC:{host['mac']}{os_str}")
            host_item.setForeground(0, QColor("#00ff9f"))
            host_item.setExpanded(True)

            for port in host["ports"]:
                if port["state"] != "open":
                    continue
                p_item = QTreeWidgetItem(host_item)
                p_item.setText(0, f"  {port['portid']}/{port['protocol']}")
                p_item.setText(1, port["service"])
                ver = f"{port['product']} {port['version']}".strip()
                p_item.setText(2, ver)
                p_item.setText(3, port["extrainfo"])
                p_item.setForeground(0, QColor("#ffd700"))

                for sc in port["scripts"]:
                    sc_item = QTreeWidgetItem(p_item)
                    sc_item.setText(0, "    script")
                    sc_item.setText(1, sc[:200])
                    sc_item.setForeground(0, QColor("#1e90ff"))

            for sc in host["host_scripts"]:
                sc_item = QTreeWidgetItem(host_item)
                sc_item.setText(0, f"  [script] {sc['id']}")
                sc_item.setText(1, sc["output"][:200])
                sc_item.setForeground(0, QColor("#ff8c00"))

        self._log.append_line("[+] Service inspection complete", "#32cd32")

    def _stop(self):
        if self._worker:
            self._worker.cancel()
        self._progress.setVisible(False)
        self._btn_run.setEnabled(True)
        self._btn_stop.setEnabled(False)

    def _clear(self):
        self._tree.clear()
        self._log.clear_log()


# ──────────────────────────── VULN SCANNER TAB ────────────────────────────────

class VulnScannerTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker: Optional[ScanWorker] = None
        self._xml_buf: list[str] = []
        self._findings: list[dict] = []
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)

        ctrl = QGroupBox("Vulnerability Scanning")
        form = QGridLayout(ctrl)

        form.addWidget(QLabel("Target:"), 0, 0)
        self._target = QLineEdit()
        self._target.setPlaceholderText("IP or range")
        form.addWidget(self._target, 0, 1, 1, 3)

        form.addWidget(QLabel("Port(s):"), 1, 0)
        self._ports = QLineEdit()
        self._ports.setPlaceholderText("leave blank = top 1000")
        form.addWidget(self._ports, 1, 1, 1, 3)

        form.addWidget(QLabel("Scanner:"), 2, 0)
        self._scanner_tabs = QComboBox()
        self._scanner_tabs.addItems([
            "Nmap NSE – vuln",
            "Nmap NSE – auth (default credentials)",
            "Nmap NSE – malware",
            "Nmap NSE – exploit",
            "Nmap NSE – custom scripts",
            "Nikto  (web server)",
            "SSLScan  (TLS/SSL audit)",
            "Netscanner  (NetBIOS / host info, macOS)",
        ])
        form.addWidget(self._scanner_tabs, 2, 1, 1, 2)

        form.addWidget(QLabel("Custom NSE:"), 3, 0)
        self._custom_nse = QLineEdit()
        self._custom_nse.setPlaceholderText("e.g. smb-vuln-*,http-shellshock")
        form.addWidget(self._custom_nse, 3, 1, 1, 3)

        form.addWidget(QLabel("Timing:"), 4, 0)
        self._timing = QComboBox()
        self._timing.addItems(["T1","T2","T3","T4","T5"])
        self._timing.setCurrentIndex(3)
        form.addWidget(self._timing, 4, 1)

        btn_row = QHBoxLayout()
        self._btn_scan  = QPushButton("Start Vuln Scan")
        self._btn_scan.setProperty("role", "go")
        self._btn_stop  = QPushButton("Stop")
        self._btn_stop.setProperty("role", "stop")
        self._btn_stop.setEnabled(False)
        self._btn_clear = QPushButton("Clear")
        btn_row.addWidget(self._btn_scan)
        btn_row.addWidget(self._btn_stop)
        btn_row.addWidget(self._btn_clear)
        btn_row.addStretch()
        self._lbl_status = QLabel("")
        self._lbl_status.setStyleSheet("color:#8090b0;")
        btn_row.addWidget(self._lbl_status)
        form.addLayout(btn_row, 5, 0, 1, 4)

        root.addWidget(ctrl)

        split = QSplitter(Qt.Orientation.Vertical)

        self._table = make_table(["Host", "Port", "Plugin / Script",
                                   "Severity", "Finding"])
        self._table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.Stretch)
        split.addWidget(self._table)

        self._log = TerminalOutput()
        self._log.setMaximumHeight(220)
        split.addWidget(self._log)
        split.setSizes([400, 220])
        root.addWidget(split)

        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setVisible(False)
        root.addWidget(self._progress)

        self._btn_scan.clicked.connect(self._start)
        self._btn_stop.clicked.connect(self._stop)
        self._btn_clear.clicked.connect(self._clear)

    def set_target(self, ip: str):
        self._target.setText(ip)

    def set_nikto_target(self, ip: str, port: str):
        self._target.setText(ip)
        self._ports.setText(port)
        self._scanner_tabs.setCurrentIndex(5)

    def _build_cmd(self) -> tuple[list, bool]:
        target = self._target.text().strip()
        timing = f"-T{self._timing.currentIndex() + 1}"
        ports  = self._ports.text().strip()
        idx    = self._scanner_tabs.currentIndex()

        if idx == 5:  # nikto
            cmd = ["nikto", "-h", target]
            if ports:
                cmd += ["-p", ports]
            cmd += ["-Format", "txt", "-nointeractive"]
            return cmd, False

        if idx == 6:  # sslscan
            p = ports or "443"
            return ["sslscan", f"{target}:{p}"], False

        if idx == 7:  # netscanner (replaces nbtscan on macOS)
            cmd = ["netscanner"] if tool_exists("netscanner") else ["nbtscan", "-r"]
            return cmd + [target], True

        script_map = {
            0: "vuln",
            1: "auth",
            2: "malware",
            3: "exploit",
            4: self._custom_nse.text().strip() or "vuln",
        }
        scripts = script_map[idx]
        cmd = ["nmap", timing, f"--script={scripts}"]
        if ports:
            cmd += ["-p", ports]
        else:
            cmd += ["--top-ports", "1000"]
        cmd += ["-sV", "-oX", "-", target]
        return cmd, True

    def _start(self):
        if not self._target.text().strip():
            QMessageBox.warning(self, "No Target", "Enter a target.")
            return
        cmd, sudo = self._build_cmd()
        if sudo and not SudoSession.prompt(self):
            return
        self._log.append_line(f"[*] {' '.join(cmd)}", "#1e90ff")
        self._xml_buf.clear()
        self._in_xml = False
        self._progress.setVisible(True)
        self._btn_scan.setEnabled(False)
        self._btn_stop.setEnabled(True)
        self._lbl_status.setText("Scanning…")
        self._current_scanner = self._scanner_tabs.currentIndex()

        self._worker = ScanWorker(cmd, use_sudo=sudo)
        self._worker.line_out.connect(self._on_line)
        self._worker.finished.connect(self._on_done)
        self._worker.error_sig.connect(lambda m: self._log.append_line(m))
        self._worker.start()

    def _on_line(self, line: str):
        self._log.append_line(line)
        if "<?xml" in line or "<nmaprun" in line:
            self._in_xml = True
        if self._in_xml:
            self._xml_buf.append(line)

        # nikto output: "+ OSVDB-3268: /dir: ..."
        m = re.match(r'\+\s+(?:(OSVDB-\d+|CVE-[\d-]+):\s+)?(.+)', line)
        if m and self._current_scanner == 5:
            ref   = m.group(1) or "INFO"
            desc  = m.group(2).strip()
            sev   = "HIGH" if "OSVDB" in ref else "INFO"
            host  = self._target.text().strip()
            port  = self._ports.text().strip() or "80"
            self._add_finding(host, port, "nikto", sev, desc)

    def _on_done(self, rc: int, full: str):
        self._progress.setVisible(False)
        self._btn_scan.setEnabled(True)
        self._btn_stop.setEnabled(False)

        if self._in_xml:
            xml_text = "\n".join(self._xml_buf)
            for host in parse_nmap_xml(xml_text):
                for script in host["host_scripts"]:
                    sev = self._classify_nse(script["output"])
                    self._add_finding(host["ip"], "", script["id"],
                                      sev, script["output"][:300])
                for port in host["ports"]:
                    for sc_text in port["scripts"]:
                        sev = self._classify_nse(sc_text)
                        m = re.match(r'\[(.+?)\]\s*(.*)', sc_text, re.S)
                        name = m.group(1) if m else "script"
                        body = m.group(2) if m else sc_text
                        self._add_finding(host["ip"], port["portid"],
                                          name, sev, body[:300])

        count = self._table.rowCount()
        self._lbl_status.setText(f"{count} finding(s)")
        self._log.append_line(f"[+] Vuln scan complete – {count} findings (rc={rc})",
                               "#32cd32")

    def _classify_nse(self, text: str) -> str:
        lo = text.lower()
        if any(k in lo for k in ("vulnerable", "exploit", "rce", "remote code")):
            return "CRITICAL"
        if any(k in lo for k in ("high", "cve-", "denial", "overflow")):
            return "HIGH"
        if any(k in lo for k in ("medium", "information disclosure", "cross-site")):
            return "MEDIUM"
        if any(k in lo for k in ("low", "default cred")):
            return "LOW"
        return "INFO"

    def _add_finding(self, host, port, plugin, sev, desc):
        color = RISK.get(sev, RISK["UNKNOWN"])
        row = add_table_row(self._table, [host, port, plugin, sev, desc],
                            color=color)
        item = self._table.item(row, 3)
        item.setBackground(QColor(color + "33"))
        self._findings.append({"host": host, "port": port,
                                "plugin": plugin, "severity": sev, "desc": desc})

    def _stop(self):
        if self._worker:
            self._worker.cancel()
        self._progress.setVisible(False)
        self._btn_scan.setEnabled(True)
        self._btn_stop.setEnabled(False)
        self._lbl_status.setText("Stopped")

    def _clear(self):
        self._table.setRowCount(0)
        self._log.clear_log()
        self._findings.clear()
        self._lbl_status.setText("")

    def get_findings(self) -> list[dict]:
        return list(self._findings)


# ──────────────────────────── WIFI AUDIT TAB ──────────────────────────────────

class WiFiAuditTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker: Optional[ScanWorker] = None
        self._mon_iface: str = ""
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)

        iface_grp = QGroupBox("Interface Management")
        iform = QGridLayout(iface_grp)

        iform.addWidget(QLabel("Interface:"), 0, 0)
        self._iface_combo = QComboBox()
        iform.addWidget(self._iface_combo, 0, 1)

        self._btn_refresh_iface = QPushButton("Refresh")
        iform.addWidget(self._btn_refresh_iface, 0, 2)

        self._btn_monitor_on  = QPushButton("Enable Monitor Mode")
        self._btn_monitor_on.setProperty("role", "go")
        self._btn_monitor_off = QPushButton("Disable Monitor Mode")
        self._btn_monitor_off.setProperty("role", "stop")
        self._lbl_mon_status  = QLabel("Monitor mode: OFF")
        self._lbl_mon_status.setStyleSheet("color:#ff4444;font-weight:bold;")
        iform.addWidget(self._btn_monitor_on,  1, 0)
        iform.addWidget(self._btn_monitor_off, 1, 1)
        iform.addWidget(self._lbl_mon_status,  1, 2)

        root.addWidget(iface_grp)

        scan_grp = QGroupBox("WiFi Network Scan  (airodump-ng)")
        sform = QGridLayout(scan_grp)

        sform.addWidget(QLabel("Channel:"), 0, 0)
        self._channel = QSpinBox()
        self._channel.setRange(0, 14)
        self._channel.setSpecialValueText("All (hop)")
        sform.addWidget(self._channel, 0, 1)

        sform.addWidget(QLabel("Band:"), 0, 2)
        self._band = QComboBox()
        self._band.addItems(["2.4 GHz (bg)", "5 GHz (a)", "Both (abg)"])
        sform.addWidget(self._band, 0, 3)

        sform.addWidget(QLabel("Duration (s):"), 0, 4)
        self._scan_dur = QSpinBox()
        self._scan_dur.setRange(10, 600)
        self._scan_dur.setValue(60)
        sform.addWidget(self._scan_dur, 0, 5)

        btn_row = QHBoxLayout()
        self._btn_scan  = QPushButton("Start WiFi Scan")
        self._btn_scan.setProperty("role", "go")
        self._btn_stop  = QPushButton("Stop Scan")
        self._btn_stop.setProperty("role", "stop")
        self._btn_stop.setEnabled(False)
        self._btn_wps   = QPushButton("WPS Scan (wash)")
        self._btn_clear = QPushButton("Clear")
        btn_row.addWidget(self._btn_scan)
        btn_row.addWidget(self._btn_stop)
        btn_row.addWidget(self._btn_wps)
        btn_row.addWidget(self._btn_clear)
        btn_row.addStretch()
        sform.addLayout(btn_row, 1, 0, 1, 6)

        root.addWidget(scan_grp)

        split = QSplitter(Qt.Orientation.Vertical)

        self._ap_table = make_table([
            "BSSID", "ESSID (SSID)", "Ch", "Frequency",
            "Encryption", "Cipher", "Auth", "Signal (dBm)",
            "Beacons", "Clients", "WPS"
        ])
        split.addWidget(self._ap_table)

        self._client_table = make_table([
            "Client MAC", "Associated BSSID", "ESSID", "Signal", "Packets"
        ])
        split.addWidget(self._client_table)

        self._log = TerminalOutput()
        self._log.setMaximumHeight(180)
        split.addWidget(self._log)
        split.setSizes([280, 180, 180])
        root.addWidget(split)

        # WPS results
        wps_grp = QGroupBox("WPS Vulnerabilities  (wash)")
        wps_layout = QVBoxLayout(wps_grp)
        self._wps_table = make_table([
            "BSSID", "ESSID", "Ch", "WPS Version", "WPS Locked", "RSSI"
        ])
        wps_layout.addWidget(self._wps_table)
        root.addWidget(wps_grp)

        self._refresh_ifaces()
        self._btn_refresh_iface.clicked.connect(self._refresh_ifaces)
        self._btn_monitor_on.clicked.connect(self._enable_monitor)
        self._btn_monitor_off.clicked.connect(self._disable_monitor)
        self._btn_scan.clicked.connect(self._start_scan)
        self._btn_stop.clicked.connect(self._stop_scan)
        self._btn_wps.clicked.connect(self._start_wps)
        self._btn_clear.clicked.connect(self._clear)

    def _refresh_ifaces(self):
        self._iface_combo.clear()
        for iface in get_wifi_interfaces():
            self._iface_combo.addItem(iface)
        if self._iface_combo.count() == 0:
            self._iface_combo.addItem("(no wifi interface found)")

    def _enable_monitor(self):
        iface = self._iface_combo.currentText()
        if not iface or "no wifi" in iface:
            QMessageBox.warning(self, "No Interface", "Select a WiFi interface first.")
            return
        self._log.append_line(f"[*] Enabling monitor mode on {iface}…", "#1e90ff")
        worker = ScanWorker(["airmon-ng", "start", iface], use_sudo=True)
        worker.line_out.connect(self._on_monitor_line)
        worker.finished.connect(self._on_monitor_done)
        worker.start()
        self._mon_worker = worker

    def _on_monitor_line(self, line: str):
        self._log.append_line(line)
        m = re.search(r'(mon\d+|\w+mon)', line)
        if m:
            self._mon_iface = m.group(1)

    def _on_monitor_done(self, rc: int, full: str):
        if not self._mon_iface:
            # try wlan0mon
            iface = self._iface_combo.currentText()
            self._mon_iface = iface + "mon"
        self._lbl_mon_status.setText(f"Monitor mode: ON  ({self._mon_iface})")
        self._lbl_mon_status.setStyleSheet("color:#32cd32;font-weight:bold;")
        self._log.append_line(f"[+] Monitor interface: {self._mon_iface}", "#32cd32")

    def _disable_monitor(self):
        iface = self._mon_iface or self._iface_combo.currentText() + "mon"
        self._log.append_line(f"[*] Stopping monitor mode…", "#1e90ff")
        worker = ScanWorker(["airmon-ng", "stop", iface], use_sudo=True)
        worker.line_out.connect(self._log.append_line)
        worker.finished.connect(lambda rc, _:
            (self._lbl_mon_status.setText("Monitor mode: OFF"),
             self._lbl_mon_status.setStyleSheet("color:#ff4444;font-weight:bold;")))
        worker.start()
        self._mon_iface = ""

    def _start_scan(self):
        iface = self._mon_iface
        if not iface:
            QMessageBox.warning(self, "No Monitor Interface",
                                "Enable monitor mode first.")
            return
        ch = self._channel.value()
        band_map = {0: "bg", 1: "a", 2: "abg"}
        band = band_map[self._band.currentIndex()]
        dur  = self._scan_dur.value()

        cmd = ["airodump-ng", iface, "--band", band,
               "--output-format", "csv",
               "--write", "/tmp/secstack_airodump",
               "--write-interval", "5"]
        if ch > 0:
            cmd += ["-c", str(ch)]

        self._log.append_line(f"[*] {' '.join(cmd)}", "#1e90ff")
        self._log.append_line(f"[*] Scanning for {dur}s…", "#1e90ff")
        self._btn_scan.setEnabled(False)
        self._btn_stop.setEnabled(True)

        self._worker = ScanWorker(cmd, use_sudo=True)
        self._worker.line_out.connect(self._on_airodump_line)
        self._worker.finished.connect(self._on_airodump_done)
        self._worker.error_sig.connect(lambda m: self._log.append_line(m))
        self._worker.start()
        QTimer.singleShot(dur * 1000, self._stop_scan)

    def _on_airodump_line(self, line: str):
        self._log.append_line(line)
        # parse CSV-style output from airodump-ng live output
        # Format: BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 14:
            bssid = parts[0]
            if re.match(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', bssid):
                ch    = parts[3]
                enc   = parts[5]
                ciph  = parts[6]
                auth  = parts[7]
                pwr   = parts[8]
                beac  = parts[9]
                essid = parts[13]
                self._add_ap(bssid, essid, ch, "", enc, ciph, auth, pwr, beac, "", "")

    def _on_airodump_done(self, rc: int, full: str):
        self._btn_scan.setEnabled(True)
        self._btn_stop.setEnabled(False)
        # try reading the CSV file
        csv_path = Path("/tmp/secstack_airodump-01.csv")
        if csv_path.exists():
            self._parse_airodump_csv(csv_path.read_text(errors="replace"))
        self._log.append_line(
            f"[+] Airodump-ng done. {self._ap_table.rowCount()} APs found.", "#32cd32")

    def _parse_airodump_csv(self, text: str):
        lines = text.splitlines()
        in_ap = True
        for line in lines:
            if line.strip() == "":
                in_ap = False
                continue
            parts = [p.strip() for p in line.split(",")]
            if in_ap and len(parts) >= 14:
                bssid = parts[0]
                if not re.match(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', bssid):
                    continue
                ch, enc, ciph, auth = parts[3], parts[5], parts[6], parts[7]
                pwr, beac, essid    = parts[8], parts[9], parts[13]
                self._add_ap(bssid, essid, ch, "", enc, ciph, auth, pwr, beac, "", "")
            elif not in_ap and len(parts) >= 7:
                mac = parts[0]
                if not re.match(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', mac):
                    continue
                bssid, essid = parts[5], parts[6] if len(parts) > 6 else ""
                pwr, pkts = parts[3], parts[4]
                self._add_client(mac, bssid, essid, pwr, pkts)

    def _add_ap(self, bssid, essid, ch, freq, enc, ciph, auth, pwr, beac, clients, wps):
        for r in range(self._ap_table.rowCount()):
            if self._ap_table.item(r, 0).text() == bssid:
                return
        color = ""
        if "WEP" in enc.upper():
            color = RISK["CRITICAL"]
        elif "WPA" in enc.upper() and "WPA2" not in enc.upper():
            color = RISK["HIGH"]
        add_table_row(self._ap_table,
                      [bssid, essid, ch, freq, enc, ciph, auth, pwr, beac, clients, wps],
                      color=color)

    def _add_client(self, mac, bssid, essid, pwr, pkts):
        add_table_row(self._client_table, [mac, bssid, essid, pwr, pkts])

    def _start_wps(self):
        iface = self._mon_iface
        if not iface:
            QMessageBox.warning(self, "No Monitor Interface",
                                "Enable monitor mode first.")
            return
        cmd = ["wash", "-i", iface, "-C"]
        self._log.append_line(f"[*] {' '.join(cmd)}", "#1e90ff")
        worker = ScanWorker(cmd, use_sudo=True)
        worker.line_out.connect(self._on_wps_line)
        worker.error_sig.connect(lambda m: self._log.append_line(m))
        worker.start()
        self._wps_worker = worker
        QTimer.singleShot(30000, worker.cancel)

    def _on_wps_line(self, line: str):
        self._log.append_line(line)
        # wash output: BSSID Ch dBm WPS Lck ESSID
        m = re.match(
            r'((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})\s+(\d+)\s+(-\d+)\s+([\d.]+)\s+(Yes|No)\s+(.*)',
            line.strip()
        )
        if m:
            bssid, ch, rssi, ver, locked, essid = m.groups()
            color = RISK["HIGH"] if locked == "No" else ""
            add_table_row(self._wps_table,
                          [bssid, essid, ch, ver, locked, rssi], color=color)

    def _stop_scan(self):
        if self._worker:
            self._worker.cancel()
        self._btn_scan.setEnabled(True)
        self._btn_stop.setEnabled(False)

    def _clear(self):
        self._ap_table.setRowCount(0)
        self._client_table.setRowCount(0)
        self._wps_table.setRowCount(0)
        self._log.clear_log()


# ──────────────────────────── METASPLOIT CONSOLE TAB ─────────────────────────

class MetasploitTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._proc: Optional[subprocess.Popen] = None
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)

        info = QLabel(
            "Interactive msfconsole — type commands and press Enter. "
            "Use for post-discovery exploit validation ONLY on networks you own."
        )
        info.setStyleSheet("color:#ffd700;font-size:11px;padding:4px;")
        info.setWordWrap(True)
        root.addWidget(info)

        self._output = TerminalOutput()
        root.addWidget(self._output)

        inp_row = QHBoxLayout()
        self._input = QLineEdit()
        self._input.setPlaceholderText("msf > type command here…")
        self._input.returnPressed.connect(self._send_cmd)
        self._btn_send  = QPushButton("Send")
        self._btn_send.clicked.connect(self._send_cmd)
        self._btn_start = QPushButton("Start msfconsole")
        self._btn_start.setProperty("role", "go")
        self._btn_start.clicked.connect(self._start_msf)
        self._btn_kill  = QPushButton("Kill")
        self._btn_kill.setProperty("role", "stop")
        self._btn_kill.clicked.connect(self._kill_msf)
        self._btn_kill.setEnabled(False)
        inp_row.addWidget(self._input)
        inp_row.addWidget(self._btn_send)
        inp_row.addWidget(self._btn_start)
        inp_row.addWidget(self._btn_kill)
        root.addLayout(inp_row)

        # quick module helpers
        qm_grp = QGroupBox("Quick Module Templates")
        qm_layout = QGridLayout(qm_grp)
        templates = [
            ("SMB MS17-010", "use exploit/windows/smb/ms17_010_eternalblue\nset RHOSTS {target}\nrun"),
            ("SSH BruteForce", "use auxiliary/scanner/ssh/ssh_login\nset RHOSTS {target}\nset USER_FILE /usr/share/wordlists/metasploit/unix_users.txt\nset PASS_FILE /usr/share/wordlists/metasploit/unix_passwords.txt\nrun"),
            ("Port Scan", "use auxiliary/scanner/portscan/tcp\nset RHOSTS {target}\nset PORTS 1-1024\nrun"),
            ("HTTP Version", "use auxiliary/scanner/http/http_version\nset RHOSTS {target}\nrun"),
            ("FTP Anon",  "use auxiliary/scanner/ftp/anonymous\nset RHOSTS {target}\nrun"),
            ("SMB Version","use auxiliary/scanner/smb/smb_version\nset RHOSTS {target}\nrun"),
        ]
        self._tpl_target = QLineEdit()
        self._tpl_target.setPlaceholderText("target IP for templates")
        qm_layout.addWidget(QLabel("Template target:"), 0, 0)
        qm_layout.addWidget(self._tpl_target, 0, 1, 1, 3)
        for i, (name, cmd) in enumerate(templates):
            btn = QPushButton(name)
            btn.clicked.connect(lambda _, c=cmd: self._run_template(c))
            qm_layout.addWidget(btn, 1 + i // 3, i % 3)
        root.addWidget(qm_grp)

    def _start_msf(self):
        if not tool_exists("msfconsole"):
            QMessageBox.warning(self, "Missing Tool",
                                "msfconsole not found. Install Metasploit Framework.")
            return
        self._output.append_line("[*] Starting msfconsole…", "#1e90ff")
        self._proc = subprocess.Popen(
            ["msfconsole", "-q"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        self._btn_start.setEnabled(False)
        self._btn_kill.setEnabled(True)
        self._reader = ScanWorker.__new__(ScanWorker)
        QThread.__init__(self._reader)
        proc = self._proc
        out  = self._output

        def _run():
            for line in iter(proc.stdout.readline, ""):
                out.append_line(line.rstrip("\n"))
        import threading
        t = threading.Thread(target=_run, daemon=True)
        t.start()

    def _send_cmd(self):
        cmd = self._input.text().strip()
        if not cmd or not self._proc:
            return
        self._output.append_line(f"msf > {cmd}", "#e94560")
        try:
            self._proc.stdin.write(cmd + "\n")
            self._proc.stdin.flush()
        except Exception as e:
            self._output.append_line(f"[!] {e}")
        self._input.clear()

    def _run_template(self, template: str):
        target = self._tpl_target.text().strip() or "TARGET_IP"
        for line in template.replace("{target}", target).splitlines():
            self._input.setText(line)
            self._send_cmd()

    def _kill_msf(self):
        if self._proc:
            try:
                self._proc.terminate()
            except Exception:
                pass
            self._proc = None
        self._btn_start.setEnabled(True)
        self._btn_kill.setEnabled(False)
        self._output.append_line("[*] msfconsole terminated", "#ff4444")


# ──────────────────────────── REPORTS TAB ─────────────────────────────────────

class ReportsTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._findings: list[dict] = []
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)

        btn_row = QHBoxLayout()
        self._btn_refresh = QPushButton("Collect All Findings")
        self._btn_refresh.setProperty("role", "go")
        self._btn_html    = QPushButton("Export HTML Report")
        self._btn_json    = QPushButton("Export JSON")
        self._btn_clear   = QPushButton("Clear")
        for btn in (self._btn_refresh, self._btn_html,
                    self._btn_json, self._btn_clear):
            btn_row.addWidget(btn)
        btn_row.addStretch()
        root.addLayout(btn_row)

        # summary stats
        stats_grp = QGroupBox("Risk Summary")
        stats_layout = QHBoxLayout(stats_grp)
        self._risk_labels: dict[str, QLabel] = {}
        for sev, color in RISK.items():
            col = QVBoxLayout()
            lbl_n = QLabel("0")
            lbl_n.setStyleSheet(
                f"color:{color};font-size:28px;font-weight:bold;text-align:center;")
            lbl_n.setAlignment(Qt.AlignmentFlag.AlignCenter)
            lbl_s = QLabel(sev)
            lbl_s.setAlignment(Qt.AlignmentFlag.AlignCenter)
            col.addWidget(lbl_n)
            col.addWidget(lbl_s)
            stats_layout.addLayout(col)
            self._risk_labels[sev] = lbl_n
        root.addWidget(stats_grp)

        self._table = make_table(["Host", "Port", "Plugin", "Severity",
                                   "Finding", "Remediation"])
        self._table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self._table)

        self._btn_refresh.clicked.connect(self._collect)
        self._btn_html.clicked.connect(self._export_html)
        self._btn_json.clicked.connect(self._export_json)
        self._btn_clear.clicked.connect(self._clear)

    def load_findings(self, findings: list[dict]):
        self._findings = findings
        self._rebuild_table()

    def _collect(self):
        # gather from parent tabs
        mw = self.parent()
        if mw and hasattr(mw, "vuln_tab"):
            self._findings = mw.vuln_tab.get_findings()
        self._rebuild_table()

    def _rebuild_table(self):
        self._table.setRowCount(0)
        counts = {k: 0 for k in RISK}
        for f in self._findings:
            sev   = f.get("severity", "INFO")
            color = RISK.get(sev, RISK["UNKNOWN"])
            rem   = self._remediation(f)
            row   = add_table_row(
                self._table,
                [f["host"], f.get("port",""), f["plugin"],
                 sev, f["desc"], rem],
                color=color
            )
            self._table.item(row, 3).setBackground(QColor(color + "33"))
            counts[sev] = counts.get(sev, 0) + 1
        for sev, lbl in self._risk_labels.items():
            lbl.setText(str(counts.get(sev, 0)))

    def _remediation(self, finding: dict) -> str:
        lo = finding.get("desc", "").lower() + finding.get("plugin", "").lower()
        if "ms17-010" in lo or "eternalblue" in lo:
            return "Patch: apply MS17-010 / KB4012212. Block SMB 445 at perimeter."
        if "smb" in lo:
            return "Disable SMBv1. Restrict port 445 to trusted hosts. Patch OS."
        if "ssl" in lo or "tls" in lo:
            return "Upgrade to TLS 1.2+. Disable SSLv2/3, TLS 1.0/1.1. Renew cert."
        if "default" in lo and "cred" in lo:
            return "Change default credentials immediately. Enforce password policy."
        if "open" in lo and ("23" in finding.get("port","") or "telnet" in lo):
            return "Disable Telnet. Use SSH instead. Block port 23 at firewall."
        if "ftp" in lo:
            return "Disable anonymous FTP. Use SFTP/SCP. Restrict to known IPs."
        if "wep" in lo:
            return "WEP is broken — upgrade to WPA2/WPA3 immediately."
        if "wps" in lo:
            return "Disable WPS. It is vulnerable to PIN brute-force (Reaver)."
        if "http" in lo:
            return "Enable HTTPS, HSTS. Update web server. Remove server banners."
        return "Review finding, apply vendor patch, restrict network access."

    def _export_html(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Save HTML Report", f"secstack_report_{_now()}.html",
            "HTML Files (*.html)"
        )
        if not path:
            return
        html = self._build_html()
        Path(path).write_text(html, encoding="utf-8")
        QMessageBox.information(self, "Saved", f"Report saved to:\n{path}")

    def _export_json(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Save JSON", f"secstack_{_now()}.json",
            "JSON Files (*.json)"
        )
        if not path:
            return
        data = {
            "generated": datetime.datetime.now().isoformat(),
            "findings": self._findings,
        }
        Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")
        QMessageBox.information(self, "Saved", f"JSON saved to:\n{path}")

    def _build_html(self) -> str:
        rows = ""
        for f in self._findings:
            sev   = f.get("severity", "INFO")
            color = RISK.get(sev, "#888")
            rows += (
                f'<tr><td>{f["host"]}</td><td>{f.get("port","")}</td>'
                f'<td>{f["plugin"]}</td>'
                f'<td style="color:{color};font-weight:bold">{sev}</td>'
                f'<td>{f["desc"][:200]}</td>'
                f'<td>{self._remediation(f)}</td></tr>\n'
            )
        return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>SecStack Network Audit Report</title>
<style>
body{{font-family:monospace;background:#12121f;color:#dde1e7;padding:20px}}
h1{{color:#e94560}}table{{border-collapse:collapse;width:100%}}
th{{background:#0e1a36;color:#e94560;padding:8px;text-align:left}}
td{{padding:6px 8px;border-bottom:1px solid #1f2040}}
tr:hover{{background:#1f2040}}
</style></head><body>
<h1>SecStack Network Audit Report</h1>
<p>Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
<p>Total findings: {len(self._findings)}</p>
<table><thead><tr>
<th>Host</th><th>Port</th><th>Plugin</th><th>Severity</th><th>Finding</th><th>Remediation</th>
</tr></thead><tbody>
{rows}
</tbody></table></body></html>"""

    def _clear(self):
        self._findings.clear()
        self._table.setRowCount(0)
        for lbl in self._risk_labels.values():
            lbl.setText("0")


def _now() -> str:
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


# ──────────────────────────── MAIN WINDOW ─────────────────────────────────────

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"SecStack Network Auditor  v{APP_VERSION}")
        self.resize(1280, 860)
        self._build_ui()

    def _build_ui(self):
        self._tabs = QTabWidget()
        self._tabs.setDocumentMode(True)
        self.setCentralWidget(self._tabs)

        self.dash_tab     = DashboardTab()
        self.disc_tab     = HostDiscoveryTab()
        self.port_tab     = PortScannerTab()
        self.svc_tab      = ServiceInspectorTab()
        self.vuln_tab     = VulnScannerTab()
        self.wifi_tab     = WiFiAuditTab()
        self.msf_tab      = MetasploitTab()
        self.report_tab   = ReportsTab()

        icons = ["⬛","🔍","⚡","🔎","⚠️","📡","💀","📋"]
        names = ["Dashboard","Host Discovery","Port Scanner",
                 "Service Inspector","Vuln Scanner","WiFi Audit",
                 "Metasploit","Reports"]
        tabs  = [self.dash_tab, self.disc_tab, self.port_tab, self.svc_tab,
                 self.vuln_tab, self.wifi_tab, self.msf_tab, self.report_tab]
        for tab, name in zip(tabs, names):
            self._tabs.addTab(tab, name)

        # wire up cross-tab actions
        self.dash_tab.request_switch.connect(self._tabs.setCurrentIndex)
        self.disc_tab.hosts_found.connect(self._on_hosts_found)

        # status bar
        self._status = QStatusBar()
        self.setStatusBar(self._status)
        self._status.showMessage(
            f"SecStack v{APP_VERSION}  —  Ready  ·  {datetime.datetime.now():%Y-%m-%d %H:%M}"
        )

        # toolbar
        tb = QToolBar("Quick Actions")
        tb.setMovable(False)
        self.addToolBar(tb)
        act_disc  = QAction("Host Discovery", self)
        act_port  = QAction("Port Scan", self)
        act_vuln  = QAction("Vuln Scan", self)
        act_wifi  = QAction("WiFi Audit", self)
        act_rep   = QAction("Reports", self)
        act_disc.triggered.connect(lambda: self._tabs.setCurrentIndex(1))
        act_port.triggered.connect(lambda: self._tabs.setCurrentIndex(2))
        act_vuln.triggered.connect(lambda: self._tabs.setCurrentIndex(4))
        act_wifi.triggered.connect(lambda: self._tabs.setCurrentIndex(5))
        act_rep.triggered.connect(lambda: self._tabs.setCurrentIndex(7))
        for a in (act_disc, act_port, act_vuln, act_wifi, act_rep):
            tb.addAction(a)

        # auto-populate target from dashboard
        self._tabs.currentChanged.connect(self._on_tab_change)

    def _on_tab_change(self, idx: int):
        net = self.dash_tab.current_network()
        if not net:
            return
        cidr  = net["cidr"]
        iface = net["iface"]
        if idx == 1:
            self.disc_tab.set_iface(iface)          # always update interface
            if not self.disc_tab._target.text():
                self.disc_tab.set_target(cidr)
        elif idx == 2:
            if not self.port_tab._target.text():
                self.port_tab.set_target(cidr)
        elif idx == 3:
            if not self.svc_tab._target.text():
                self.svc_tab.set_target(cidr)
        elif idx == 4:
            if not self.vuln_tab._target.text():
                self.vuln_tab.set_target(cidr)

    def _on_hosts_found(self, ips: list[str]):
        if ips:
            targets = " ".join(ips[:50])  # cap for sanity
            self._status.showMessage(
                f"Discovery: {len(ips)} host(s) found  →  "
                "switch to Port Scanner to scan them"
            )

    def send_to_port_scanner(self, ip: str):
        self.port_tab.set_target(ip)
        self._tabs.setCurrentIndex(2)

    def send_to_service(self, ip: str):
        self.svc_tab.set_target(ip)
        self._tabs.setCurrentIndex(3)

    def send_to_nikto(self, ip: str, port: str):
        self.vuln_tab.set_nikto_target(ip, port)
        self._tabs.setCurrentIndex(4)


# ──────────────────────────── entry point ─────────────────────────────────────

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("SecStack")
    app.setApplicationVersion(APP_VERSION)
    app.setStyleSheet(DARK_QSS)

    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
