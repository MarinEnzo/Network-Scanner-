"""
╔══════════════════════════════════════════════════════════════════╗
║           NETWORK SCANNER — Projeto de Cybersegurança            ║
║                    Interface estilo radar                        ║
╚══════════════════════════════════════════════════════════════════╝

CONCEITOS ABORDADOS:
  - Notação CIDR e módulo ipaddress
  - Host Discovery via TCP ping (sem root)
  - Port scan nos hosts descobertos
  - ThreadPoolExecutor para varredura paralela
  - Canvas Tkinter para desenhar o radar animado
  - Padrão produtor/consumidor com queue.Queue

USO ÉTICO: Use APENAS em redes que você possui ou tem
autorização explícita. Varreduras não autorizadas são ilegais.
"""

import socket
import threading
import ipaddress
import subprocess
import platform
import queue
import math
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog


# ══════════════════════════════════════════════════════════════════
# PASSO 1 — GERAÇÃO DE IPs A PARTIR DE NOTAÇÃO CIDR
# ══════════════════════════════════════════════════════════════════

def parse_network(cidr: str) -> list:
    """
    Converte uma notação CIDR em lista de IPs para varrer.

    O módulo ipaddress entende a notação CIDR:
      "192.168.0.0/24"  → 254 IPs (192.168.0.1 até 192.168.0.254)
      "10.0.0.0/16"     → 65534 IPs
      "192.168.1.5/32"  → 1 IP específico

    .hosts() exclui automaticamente:
      - Endereço de rede (ex: 192.168.0.0)
      - Endereço de broadcast (ex: 192.168.0.255)
    """
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        return list(net.hosts())
    except ValueError as e:
        raise ValueError(f"CIDR inválido: {e}")


# ══════════════════════════════════════════════════════════════════
# PASSO 2 — HOST DISCOVERY: DETECTAR IPs ATIVOS
# ══════════════════════════════════════════════════════════════════

# Portas comuns para tentar a conexão TCP (alternativa ao ICMP ping)
PROBE_PORTS = [80, 443, 22, 21, 23, 8080, 135, 139, 445]


def tcp_ping(ip: str, timeout: float = 0.4) -> bool:
    """
    Tenta conexão TCP em portas comuns para verificar se o host está ativo.

    Por que não usar ICMP ping?
      - ICMP requer privilégios de root/administrador
      - Muitos firewalls bloqueiam ICMP mas deixam TCP passar
      - TCP ping funciona sem permissões especiais

    Estratégia: tenta cada porta da lista PROBE_PORTS.
    Se qualquer uma responder (mesmo com "connection refused"),
    significa que o host existe e está ativo.

    "Connection refused" (errno 111) é uma RESPOSTA do host —
    diferente de "timeout" que significa que ninguém está lá.
    """
    for port in PROBE_PORTS:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            # 0 = porta aberta | 111 = recusada (mas host existe!)
            if result in (0, 111, 10061):  # 10061 = refused no Windows
                return True
        except (socket.error, OSError):
            continue
    return False


def icmp_ping(ip: str) -> bool:
    """
    Ping ICMP tradicional usando subprocess.
    Mais confiável, mas pode exigir permissões em alguns sistemas.

    O comando varia por sistema operacional:
      Linux/Mac: ping -c 1 -W 1 <ip>
      Windows:   ping -n 1 -w 1000 <ip>
    """
    sistema = platform.system().lower()
    if sistema == "windows":
        cmd = ["ping", "-n", "1", "-w", "500", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=2
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def is_host_alive(ip: str, use_icmp: bool = False) -> tuple:
    """
    Combina TCP ping e ICMP ping para máxima detecção.
    Retorna (ip_string, está_ativo, método_detectado)
    """
    ip_str = str(ip)

    # Tenta TCP primeiro (não precisa de root)
    if tcp_ping(ip_str):
        return (ip_str, True, "TCP")

    # Se TCP falhar e ICMP estiver habilitado, tenta ICMP
    if use_icmp and icmp_ping(ip_str):
        return (ip_str, True, "ICMP")

    return (ip_str, False, "")


# ══════════════════════════════════════════════════════════════════
# PASSO 3 — PORT SCAN NOS HOSTS ATIVOS
# ══════════════════════════════════════════════════════════════════

# Portas mais importantes para varrer no network scan
COMMON_PORTS = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    135:  "RPC",
    139:  "NetBIOS",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    993:  "IMAPS",
    995:  "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017:"MongoDB",
}


def scan_host_ports(ip: str, ports: dict, timeout: float = 0.5) -> dict:
    """
    Varre as portas de um único host e retorna as abertas.

    Parâmetros:
      ip      → endereço a varrer
      ports   → dicionário {numero: nome_servico}
      timeout → tempo máximo de espera por porta

    Retorna: {"ip": ip, "open_ports": [(porta, servico), ...]}
    """
    open_ports = []

    def check(port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            return port, (result == 0)
        except socket.error:
            return port, False

    # Varre todas as portas em paralelo com até 50 threads
    with ThreadPoolExecutor(max_workers=50) as ex:
        futures = {ex.submit(check, p): p for p in ports}
        for future in as_completed(futures):
            port, is_open = future.result()
            if is_open:
                service = ports.get(port, "unknown")
                open_ports.append((port, service))

    return {
        "ip": ip,
        "open_ports": sorted(open_ports, key=lambda x: x[0])
    }


def get_hostname(ip: str) -> str:
    """
    Tenta resolver o hostname reverso do IP (rDNS).
    Ex: "192.168.0.1" → "router.local"
    """
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return ""


# ══════════════════════════════════════════════════════════════════
# PASSO 4 — ORQUESTRADOR DO SCAN COMPLETO
# ══════════════════════════════════════════════════════════════════

def run_network_scan(cidr: str, result_queue: queue.Queue,
                     stop_event: threading.Event,
                     max_workers: int = 50,
                     scan_ports_flag: bool = True,
                     use_icmp: bool = False):
    """
    Orquestra o scan completo em 3 fases:
      Fase 1 → Gerar lista de IPs
      Fase 2 → Host Discovery (quais estão ativos?)
      Fase 3 → Port scan nos hosts ativos

    Usa result_queue para enviar atualizações para a GUI
    sem tocar nos widgets diretamente (thread-safety).
    """

    # ── Fase 1: Gerar IPs ──────────────────────────────────────
    result_queue.put({"type": "log", "msg": "Gerando lista de IPs...", "tag": "info"})
    try:
        hosts = parse_network(cidr)
    except ValueError as e:
        result_queue.put({"type": "error", "msg": str(e)})
        return

    total = len(hosts)
    result_queue.put({
        "type": "log",
        "msg": f"Rede: {cidr}  →  {total} endereços para varrer",
        "tag": "info"
    })
    result_queue.put({"type": "total", "value": total})

    if total > 1024:
        result_queue.put({
            "type": "log",
            "msg": f"⚠  Rede grande ({total} IPs). Isso pode demorar.",
            "tag": "warning"
        })

    # ── Fase 2: Host Discovery ─────────────────────────────────
    result_queue.put({"type": "phase", "msg": "FASE 1 — Host Discovery"})

    alive_hosts = []
    scanned = 0

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(is_host_alive, str(ip), use_icmp): ip
            for ip in hosts
        }

        for future in as_completed(futures):
            if stop_event.is_set():
                executor.shutdown(wait=False, cancel_futures=True)
                result_queue.put({"type": "stopped"})
                return

            scanned += 1
            ip_str, alive, method = future.result()
            progress = (scanned / total) * 50  # Fase 2 = 0% a 50%

            result_queue.put({
                "type": "progress",
                "value": progress,
                "scanned": scanned,
                "total": total
            })

            if alive:
                alive_hosts.append(ip_str)
                hostname = get_hostname(ip_str)
                result_queue.put({
                    "type": "host_found",
                    "ip": ip_str,
                    "hostname": hostname,
                    "method": method
                })

    result_queue.put({
        "type": "log",
        "msg": f"✔  {len(alive_hosts)} host(s) ativo(s) de {total} IPs",
        "tag": "success"
    })

    if not alive_hosts or not scan_ports_flag:
        result_queue.put({"type": "done", "hosts": alive_hosts})
        return

    # ── Fase 3: Port Scan nos hosts ativos ───────────────────────
    result_queue.put({"type": "phase", "msg": "FASE 2 — Port Scan"})

    scanned_hosts = 0
    for ip in alive_hosts:
        if stop_event.is_set():
            result_queue.put({"type": "stopped"})
            return

        result_queue.put({
            "type": "log",
            "msg": f"  Varrendo portas de {ip}...",
            "tag": "dim"
        })

        port_result = scan_host_ports(ip, COMMON_PORTS)
        scanned_hosts += 1

        # Progresso: fase 3 vai de 50% a 100%
        progress = 50 + (scanned_hosts / len(alive_hosts)) * 50
        result_queue.put({"type": "progress", "value": progress})

        result_queue.put({
            "type": "port_result",
            "ip": ip,
            "open_ports": port_result["open_ports"]
        })

    result_queue.put({"type": "done", "hosts": alive_hosts})


# ══════════════════════════════════════════════════════════════════
# PASSO 5 — INTERFACE GRÁFICA: RADAR + PAINEL DE RESULTADOS
# ══════════════════════════════════════════════════════════════════

class RadarCanvas(tk.Canvas):
    """
    Widget de radar animado desenhado com Tkinter Canvas.

    Como funciona o Canvas:
      - É uma área de desenho 2D
      - create_oval() → círculos
      - create_line() → linhas
      - create_text() → texto
      - Coordenadas em pixels a partir do canto superior esquerdo

    O efeito de varredura (sweep) é feito rotacionando uma linha
    a cada 50ms usando o método after() do Tkinter.
    """

    COLORS = {
        "bg":      "#030d06",
        "grid":    "#0a2a12",
        "ring":    "#0d3d1a",
        "sweep":   "#00ff55",
        "dot":     "#00ff88",
        "dot_old": "#005522",
        "text":    "#00cc44",
        "center":  "#00ff88",
    }

    def __init__(self, parent, size=300, **kwargs):
        super().__init__(
            parent,
            width=size, height=size,
            bg=self.COLORS["bg"],
            highlightthickness=0,
            **kwargs
        )
        self.size = size
        self.cx = size // 2      # Centro X
        self.cy = size // 2      # Centro Y
        self.radius = size // 2 - 10  # Raio do radar

        self.angle = 0           # Ângulo atual do sweep (graus)
        self.dots = []           # Lista de hosts detectados para plotar
        self.is_running = False
        self.sweep_id = None

        self._draw_static()      # Desenha grade estática

    def _draw_static(self):
        """Desenha os anéis e linhas da grade do radar."""
        # Anéis concêntricos (25%, 50%, 75%, 100% do raio)
        for fraction in [0.25, 0.5, 0.75, 1.0]:
            r = int(self.radius * fraction)
            self.create_oval(
                self.cx - r, self.cy - r,
                self.cx + r, self.cy + r,
                outline=self.COLORS["ring"],
                width=1,
                tags="static"
            )

        # Linhas de grade (cruz + diagonais)
        for angle_deg in [0, 45, 90, 135]:
            rad = math.radians(angle_deg)
            x2 = self.cx + self.radius * math.cos(rad)
            y2 = self.cy + self.radius * math.sin(rad)
            x3 = self.cx - self.radius * math.cos(rad)
            y3 = self.cy - self.radius * math.sin(rad)
            self.create_line(
                x2, y2, x3, y3,
                fill=self.COLORS["grid"],
                width=1,
                tags="static"
            )

        # Ponto central
        self.create_oval(
            self.cx - 3, self.cy - 3,
            self.cx + 3, self.cy + 3,
            fill=self.COLORS["center"],
            outline="",
            tags="static"
        )

    def _draw_sweep(self):
        """
        Redesenha a linha de varredura a cada chamada.
        Cria o efeito de "cauda" com gradiente de transparência
        usando múltiplas linhas com cores progressivamente mais escuras.
        """
        self.delete("sweep")  # Remove linha anterior

        rad = math.radians(self.angle)

        # Cauda do sweep (linhas semi-transparentes atrás da principal)
        tail_colors = ["#004d1a", "#003311", "#001a09"]
        for i, color in enumerate(tail_colors):
            tail_angle = math.radians(self.angle - (i + 1) * 12)
            tx = self.cx + self.radius * math.cos(tail_angle)
            ty = self.cy + self.radius * math.sin(tail_angle)
            self.create_line(
                self.cx, self.cy, tx, ty,
                fill=color, width=2, tags="sweep"
            )

        # Linha principal (verde brilhante)
        x2 = self.cx + self.radius * math.cos(rad)
        y2 = self.cy + self.radius * math.sin(rad)
        self.create_line(
            self.cx, self.cy, x2, y2,
            fill=self.COLORS["sweep"],
            width=2,
            tags="sweep"
        )

    def _draw_dots(self):
        """
        Plota os hosts descobertos como pontos no radar.
        Cada host recebe uma posição baseada em seu IP.
        """
        self.delete("dot")
        for dot in self.dots:
            x, y, age = dot["x"], dot["y"], dot.get("age", 0)
            # Pontos mais antigos ficam mais escuros
            color = self.COLORS["dot"] if age < 3 else self.COLORS["dot_old"]
            r = 5 if age < 3 else 3
            self.create_oval(
                x - r, y - r, x + r, y + r,
                fill=color, outline=self.COLORS["sweep"],
                width=1, tags="dot"
            )
            dot["age"] = age + 0.05  # Envelhece gradualmente

    def add_host(self, ip: str):
        """
        Adiciona um host descoberto ao radar.
        Posição calculada a partir do último octeto do IP
        para distribuir visualmente na tela.
        """
        try:
            parts = ip.split(".")
            last = int(parts[-1])
            second_last = int(parts[-2]) if len(parts) >= 2 else 0

            # Distribui por ângulo e distância baseado no IP
            angle = math.radians((last * 1.415) % 360)
            dist = self.radius * (0.3 + (second_last % 70) / 100)

            x = self.cx + dist * math.cos(angle)
            y = self.cy + dist * math.sin(angle)

            self.dots.append({"x": x, "y": y, "ip": ip, "age": 0})
        except (ValueError, IndexError):
            pass

    def start(self):
        """Inicia a animação do sweep."""
        self.is_running = True
        self._animate()

    def stop(self):
        """Para a animação."""
        self.is_running = False
        if self.sweep_id:
            self.after_cancel(self.sweep_id)

    def _animate(self):
        """
        Loop de animação: avança o ângulo e redesenha.
        after(50, ...) = 20 FPS (~50ms por frame)
        """
        self.angle = (self.angle + 3) % 360  # 3° por frame
        self._draw_sweep()
        self._draw_dots()

        if self.is_running:
            self.sweep_id = self.after(50, self._animate)

    def reset(self):
        """Limpa todos os pontos do radar."""
        self.dots.clear()
        self.delete("dot")


# ══════════════════════════════════════════════════════════════════
# PASSO 6 — JANELA PRINCIPAL DA APLICAÇÃO
# ══════════════════════════════════════════════════════════════════

class NetworkScannerApp:
    """
    Aplicação principal que conecta todos os componentes:
      - RadarCanvas → visualização animada
      - Inputs → configuração do scan
      - Log/Tabela → resultados detalhados
      - Thread + Queue → scan não-bloqueante
    """

    C = {
        "bg":       "#080f0a",
        "panel":    "#0d1a10",
        "border":   "#1a3d22",
        "accent":   "#00ff55",
        "accent2":  "#00ccff",
        "warning":  "#ffcc00",
        "danger":   "#ff4444",
        "text":     "#c8e6c9",
        "dim":      "#4a7a52",
        "success":  "#00ff88",
    }

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Network Scanner  //  Cybersecurity Tool")
        self.root.geometry("1100x720")
        self.root.configure(bg=self.C["bg"])
        self.root.resizable(True, True)

        self.result_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.is_scanning = False
        self.scan_start = None
        self.discovered_hosts = {}  # {ip: {hostname, ports}}

        self._build_ui()
        self._detect_local_network()

    # ── Construção da Interface ────────────────────────────────────

    def _build_ui(self):
        # Layout principal: esquerda (radar+config) | direita (resultados)
        self.root.columnconfigure(0, weight=0)
        self.root.columnconfigure(1, weight=1)
        self.root.rowconfigure(0, weight=1)

        self._build_left_panel()
        self._build_right_panel()
        self._build_statusbar()

    def _build_left_panel(self):
        """Painel esquerdo: radar + configurações."""
        left = tk.Frame(self.root, bg=self.C["panel"], width=360)
        left.grid(row=0, column=0, sticky="nsew", padx=(10, 5), pady=10)
        left.pack_propagate(False)

        # ── Título ──
        tk.Label(
            left,
            text="◈ NETWORK SCANNER",
            font=("Courier New", 14, "bold"),
            fg=self.C["accent"],
            bg=self.C["panel"]
        ).pack(pady=(16, 4))

        tk.Label(
            left,
            text="// authorized use only",
            font=("Courier New", 8),
            fg=self.C["dim"],
            bg=self.C["panel"]
        ).pack()

        # ── Radar ──
        radar_frame = tk.Frame(left, bg=self.C["panel"])
        radar_frame.pack(pady=12)

        self.radar = RadarCanvas(radar_frame, size=280)
        self.radar.pack()

        # Contador de hosts no radar
        self.radar_counter = tk.Label(
            radar_frame,
            text="0 hosts detectados",
            font=("Courier New", 9),
            fg=self.C["accent"],
            bg=self.C["panel"]
        )
        self.radar_counter.pack(pady=4)

        # ── Separador ──
        tk.Frame(left, bg=self.C["border"], height=1).pack(fill="x", padx=16, pady=8)

        # ── Configurações ──
        cfg = tk.Frame(left, bg=self.C["panel"])
        cfg.pack(fill="x", padx=16)

        self._input(cfg, "REDE (CIDR)", "cidr_var", "192.168.1.0/24")
        self._input(cfg, "THREADS",    "workers_var", "50")

        # Checkboxes de opções
        opt_frame = tk.Frame(cfg, bg=self.C["panel"])
        opt_frame.pack(fill="x", pady=6)

        self.scan_ports_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            opt_frame,
            text="Varrer portas comuns",
            variable=self.scan_ports_var,
            font=("Courier New", 9),
            fg=self.C["text"], bg=self.C["panel"],
            selectcolor=self.C["bg"],
            activeforeground=self.C["accent"],
            activebackground=self.C["panel"]
        ).pack(anchor="w")

        self.icmp_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            opt_frame,
            text="Usar ICMP ping (pode precisar de root)",
            variable=self.icmp_var,
            font=("Courier New", 9),
            fg=self.C["text"], bg=self.C["panel"],
            selectcolor=self.C["bg"],
            activeforeground=self.C["accent"],
            activebackground=self.C["panel"]
        ).pack(anchor="w")

        # ── Botões ──
        btn_frame = tk.Frame(left, bg=self.C["panel"])
        btn_frame.pack(pady=12, padx=16, fill="x")

        self.scan_btn = tk.Button(
            btn_frame,
            text="▶  INICIAR SCAN",
            command=self._start_scan,
            font=("Courier New", 10, "bold"),
            fg=self.C["bg"], bg=self.C["accent"],
            activeforeground=self.C["bg"],
            activebackground="#00cc44",
            relief="flat", padx=16, pady=8,
            cursor="hand2"
        )
        self.scan_btn.pack(fill="x", pady=3)

        self.stop_btn = tk.Button(
            btn_frame,
            text="■  PARAR",
            command=self._stop_scan,
            font=("Courier New", 10, "bold"),
            fg=self.C["text"], bg=self.C["danger"],
            activeforeground=self.C["text"],
            activebackground="#cc2222",
            relief="flat", padx=16, pady=8,
            cursor="hand2",
            state="disabled"
        )
        self.stop_btn.pack(fill="x", pady=3)

        tk.Button(
            btn_frame,
            text="⬇  EXPORTAR RELATÓRIO",
            command=self._export_report,
            font=("Courier New", 9, "bold"),
            fg=self.C["accent2"], bg=self.C["bg"],
            activeforeground=self.C["text"],
            activebackground=self.C["border"],
            relief="flat", padx=16, pady=6,
            cursor="hand2"
        ).pack(fill="x", pady=3)

        # ── Progresso ──
        prog_frame = tk.Frame(left, bg=self.C["panel"])
        prog_frame.pack(fill="x", padx=16, pady=(4, 0))

        style = ttk.Style()
        style.theme_use("default")
        style.configure(
            "Green.Horizontal.TProgressbar",
            troughcolor=self.C["bg"],
            background=self.C["accent"],
            bordercolor=self.C["border"]
        )

        self.progress = ttk.Progressbar(
            prog_frame,
            style="Green.Horizontal.TProgressbar",
            length=320, mode="determinate"
        )
        self.progress.pack(fill="x")

        self.phase_label = tk.Label(
            prog_frame, text="",
            font=("Courier New", 8),
            fg=self.C["dim"], bg=self.C["panel"]
        )
        self.phase_label.pack(anchor="w", pady=2)

    def _build_right_panel(self):
        """Painel direito: abas com tabela de hosts e log."""
        right = tk.Frame(self.root, bg=self.C["bg"])
        right.grid(row=0, column=1, sticky="nsew", padx=(5, 10), pady=10)

        # ── Cabeçalho ──
        header = tk.Frame(right, bg=self.C["bg"])
        header.pack(fill="x", pady=(0, 8))

        tk.Label(
            header,
            text="HOSTS DESCOBERTOS",
            font=("Courier New", 12, "bold"),
            fg=self.C["accent2"],
            bg=self.C["bg"]
        ).pack(side="left")

        self.host_count_label = tk.Label(
            header, text="0 hosts",
            font=("Courier New", 10),
            fg=self.C["accent"],
            bg=self.C["bg"]
        )
        self.host_count_label.pack(side="right")

        # ── Tabela de hosts ──
        table_frame = tk.Frame(right, bg=self.C["bg"])
        table_frame.pack(fill="both", expand=True)

        style = ttk.Style()
        style.configure(
            "Hacker.Treeview",
            background=self.C["panel"],
            foreground=self.C["text"],
            fieldbackground=self.C["panel"],
            rowheight=28,
            font=("Courier New", 9)
        )
        style.configure(
            "Hacker.Treeview.Heading",
            background=self.C["border"],
            foreground=self.C["accent"],
            font=("Courier New", 9, "bold"),
            relief="flat"
        )
        style.map("Hacker.Treeview",
                  background=[("selected", self.C["border"])],
                  foreground=[("selected", self.C["accent"])])

        cols = ("IP", "Hostname", "Status", "Portas Abertas", "Serviços")
        self.tree = ttk.Treeview(
            table_frame,
            columns=cols,
            show="headings",
            style="Hacker.Treeview"
        )

        col_widths = {"IP": 120, "Hostname": 160, "Status": 70,
                      "Portas Abertas": 130, "Serviços": 240}
        for col in cols:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=col_widths.get(col, 100), anchor="w")

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical",
                                  command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Bind para selecionar host e ver detalhes
        self.tree.bind("<<TreeviewSelect>>", self._on_host_select)

        # ── Separador ──
        tk.Frame(right, bg=self.C["border"], height=1).pack(fill="x", pady=6)

        # ── Log de atividade ──
        tk.Label(
            right,
            text="LOG DE ATIVIDADE",
            font=("Courier New", 9, "bold"),
            fg=self.C["accent2"],
            bg=self.C["bg"]
        ).pack(anchor="w")

        self.log = scrolledtext.ScrolledText(
            right,
            height=10,
            font=("Courier New", 9),
            bg=self.C["panel"],
            fg=self.C["text"],
            insertbackground=self.C["accent"],
            relief="flat",
            state="disabled"
        )
        self.log.pack(fill="x", pady=(4, 0))

        self.log.tag_config("info",    foreground=self.C["accent2"])
        self.log.tag_config("success", foreground=self.C["success"])
        self.log.tag_config("warning", foreground=self.C["warning"])
        self.log.tag_config("error",   foreground=self.C["danger"])
        self.log.tag_config("dim",     foreground=self.C["dim"])
        self.log.tag_config("host",    foreground=self.C["accent"])

    def _build_statusbar(self):
        self.status_var = tk.StringVar(value="Pronto. Configure a rede e inicie o scan.")
        tk.Label(
            self.root,
            textvariable=self.status_var,
            font=("Courier New", 9),
            fg=self.C["dim"],
            bg=self.C["border"],
            anchor="w", padx=12
        ).grid(row=1, column=0, columnspan=2, sticky="ew")

    # ── Helpers de UI ──────────────────────────────────────────────

    def _input(self, parent, label: str, attr: str, default: str):
        """Cria um campo de entrada padronizado."""
        row = tk.Frame(parent, bg=self.C["panel"])
        row.pack(fill="x", pady=3)

        tk.Label(row, text=label, width=12, anchor="w",
                 font=("Courier New", 8), fg=self.C["dim"],
                 bg=self.C["panel"]).pack(side="left")

        var = tk.StringVar(value=default)
        setattr(self, attr, var)

        tk.Entry(row, textvariable=var,
                 font=("Courier New", 10),
                 fg=self.C["text"], bg=self.C["bg"],
                 insertbackground=self.C["accent"],
                 relief="flat", bd=4).pack(side="left", fill="x", expand=True)

    def _log_msg(self, msg: str, tag: str = ""):
        self.log.config(state="normal")
        ts = datetime.now().strftime("%H:%M:%S")
        self.log.insert("end", f"[{ts}] {msg}\n", tag)
        self.log.see("end")
        self.log.config(state="disabled")

    def _add_host_to_table(self, ip: str, hostname: str,
                            open_ports: list = None):
        """Insere ou atualiza um host na tabela."""
        ports_str = ", ".join(str(p) for p, _ in (open_ports or []))
        services_str = ", ".join(s for _, s in (open_ports or []))
        status = "✔ ATIVO"

        # Verifica se já existe na tabela
        for item in self.tree.get_children():
            if self.tree.item(item)["values"][0] == ip:
                self.tree.item(item, values=(
                    ip, hostname or "–", status,
                    ports_str or "–", services_str or "–"
                ))
                return

        # Insere novo
        self.tree.insert("", "end", values=(
            ip, hostname or "–", status,
            ports_str or "–", services_str or "–"
        ))

    def _on_host_select(self, event):
        """Mostra detalhes do host selecionado na tabela."""
        selection = self.tree.selection()
        if not selection:
            return
        values = self.tree.item(selection[0])["values"]
        ip = values[0]
        self._log_msg(f"Selecionado: {ip}  |  {values[1]}  |  Portas: {values[3]}", "info")

    # ── Lógica de Scan ────────────────────────────────────────────

    def _detect_local_network(self):
        """
        Detecta automaticamente a rede local do computador
        para preencher o campo CIDR como sugestão.
        """
        try:
            # Conecta a um IP externo para descobrir o IP local
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()

            # Constrói o CIDR /24 baseado no IP local
            parts = local_ip.split(".")
            cidr = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
            self.cidr_var.set(cidr)
            self._log_msg(f"Rede local detectada: {cidr}", "info")
        except Exception:
            pass

    def _start_scan(self):
        """Valida configurações e dispara o scan em thread separada."""
        cidr = self.cidr_var.get().strip()
        if not cidr:
            messagebox.showerror("Erro", "Informe o CIDR da rede.")
            return

        try:
            workers = int(self.workers_var.get())
            if not 1 <= workers <= 500:
                raise ValueError()
        except ValueError:
            messagebox.showerror("Erro", "Threads: entre 1 e 500.")
            return

        # Verifica tamanho da rede antes de confirmar
        try:
            hosts = parse_network(cidr)
        except ValueError as e:
            messagebox.showerror("Erro", str(e))
            return

        if len(hosts) > 512:
            resp = messagebox.askyesno(
                "Rede grande",
                f"A rede tem {len(hosts)} IPs.\nIsso pode demorar bastante. Continuar?"
            )
            if not resp:
                return

        # Prepara estado
        self.discovered_hosts.clear()
        self.stop_event.clear()
        self.result_queue = queue.Queue()
        self.is_scanning = True
        self.scan_start = datetime.now()

        # Limpa UI
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.log.config(state="normal")
        self.log.delete("1.0", "end")
        self.log.config(state="disabled")
        self.radar.reset()
        self.progress["value"] = 0

        self.scan_btn.config(state="disabled")
        self.stop_btn.config(state="normal")

        self._log_msg(f"{'─'*50}", "dim")
        self._log_msg(f"Iniciando scan: {cidr}", "info")
        self._log_msg(f"Threads: {workers}  |  Port scan: {self.scan_ports_var.get()}", "info")
        self._log_msg(f"{'─'*50}", "dim")

        self.status_var.set(f"Scanning {cidr}...")
        self.radar.start()

        # Inicia thread do scanner
        self.scan_thread = threading.Thread(
            target=run_network_scan,
            args=(
                cidr,
                self.result_queue,
                self.stop_event,
                workers,
                self.scan_ports_var.get(),
                self.icmp_var.get()
            ),
            daemon=True
        )
        self.scan_thread.start()

        # Inicia polling
        self.root.after(150, self._poll_queue)

    def _stop_scan(self):
        self.stop_event.set()
        self.status_var.set("Interrompendo...")

    def _poll_queue(self):
        """
        Lê mensagens da fila e atualiza a GUI.
        Roda na thread principal a cada 150ms via after().
        """
        try:
            for _ in range(30):
                msg = self.result_queue.get_nowait()

                if msg["type"] == "done":
                    self._on_scan_done()
                    return

                if msg["type"] == "stopped":
                    self._on_scan_stopped()
                    return

                if msg["type"] == "error":
                    messagebox.showerror("Erro", msg["msg"])
                    self._finish_scan()
                    return

                if msg["type"] == "log":
                    self._log_msg(msg["msg"], msg.get("tag", ""))

                if msg["type"] == "phase":
                    self.phase_label.config(text=msg["msg"])
                    self._log_msg(f"◆ {msg['msg']}", "info")

                if msg["type"] == "total":
                    self._log_msg(f"Total de IPs: {msg['value']}", "dim")

                if msg["type"] == "progress":
                    self.progress["value"] = msg["value"]

                if msg["type"] == "host_found":
                    ip = msg["ip"]
                    hostname = msg["hostname"]
                    self.discovered_hosts[ip] = {"hostname": hostname, "ports": []}
                    self._add_host_to_table(ip, hostname)
                    self.radar.add_host(ip)
                    count = len(self.discovered_hosts)
                    self.radar_counter.config(text=f"{count} host(s) detectado(s)")
                    self.host_count_label.config(text=f"{count} hosts")
                    self._log_msg(
                        f"HOST ATIVO: {ip}  {f'({hostname})' if hostname else ''}",
                        "host"
                    )

                if msg["type"] == "port_result":
                    ip = msg["ip"]
                    ports = msg["open_ports"]
                    if ip in self.discovered_hosts:
                        self.discovered_hosts[ip]["ports"] = ports
                    hostname = self.discovered_hosts.get(ip, {}).get("hostname", "")
                    self._add_host_to_table(ip, hostname, ports)

                    if ports:
                        ports_str = ", ".join(f"{p}({s})" for p, s in ports)
                        self._log_msg(f"  {ip} → {ports_str}", "success")

        except queue.Empty:
            pass

        if self.is_scanning:
            self.root.after(150, self._poll_queue)

    def _on_scan_done(self):
        elapsed = (datetime.now() - self.scan_start).seconds
        count = len(self.discovered_hosts)
        self._log_msg(f"{'─'*50}", "dim")
        self._log_msg(f"SCAN CONCLUÍDO em {elapsed}s — {count} host(s) encontrado(s)", "success")
        self._log_msg(f"{'─'*50}", "dim")
        self.progress["value"] = 100
        self.status_var.set(f"Concluído. {count} host(s) ativos encontrados em {elapsed}s.")
        self._finish_scan()

    def _on_scan_stopped(self):
        self._log_msg("Scan interrompido pelo usuário.", "warning")
        self.status_var.set("Scan interrompido.")
        self._finish_scan()

    def _finish_scan(self):
        self.is_scanning = False
        self.scan_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.radar.stop()

    # ── Exportar relatório ────────────────────────────────────────

    def _export_report(self):
        """
        Gera um relatório em texto com todos os hosts e portas
        e salva em arquivo .txt escolhido pelo usuário.
        """
        if not self.discovered_hosts:
            messagebox.showinfo("Exportar", "Nenhum dado para exportar.")
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")],
            initialfile=f"network_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        )
        if not path:
            return

        lines = [
            "=" * 60,
            "  NETWORK SCANNER — RELATÓRIO",
            f"  Data: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}",
            f"  Rede: {self.cidr_var.get()}",
            f"  Hosts ativos: {len(self.discovered_hosts)}",
            "=" * 60, ""
        ]

        for ip, data in sorted(self.discovered_hosts.items()):
            hostname = data.get("hostname", "")
            ports = data.get("ports", [])
            lines.append(f"HOST: {ip}  {f'({hostname})' if hostname else ''}")
            if ports:
                for port, service in ports:
                    lines.append(f"  ├── Porta {port:>5}  [{service}]")
            else:
                lines.append("  └── Sem portas abertas detectadas")
            lines.append("")

        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        messagebox.showinfo("Exportar", f"Relatório salvo em:\n{path}")
        self._log_msg(f"Relatório exportado: {path}", "success")


# ══════════════════════════════════════════════════════════════════
# PASSO 7 — PONTO DE ENTRADA
# ══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    root = tk.Tk()
    app = NetworkScannerApp(root)
    root.mainloop()