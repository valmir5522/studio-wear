# ============================================================
# STUDIO WEAR - LOJA + SISTEMA DE DEFESA IA (WAF + IDS + ANOMALIA)
# Detecta: SQL Injection, XSS, Path Traversal, Forca Bruta,
# Bots, Scanner, CSRF, Upload malicioso, Velocidade anormal
# e BLOQUEIA sozinho + registra tudo no painel do lojista
# ============================================================
import os, sqlite3, urllib.parse, secrets, re, time, json, hashlib, html
from collections import defaultdict, deque
from datetime import datetime, timedelta
from werkzeug.utils import secure_filename
from flask import Flask, render_template_string, session, redirect, url_for, request, send_from_directory, abort, g, jsonify
app = Flask(__name__)
from werkzeug.middleware.proxy_fix import ProxyFix
# Em hospedagem atras de proxy, habilite somente se o provedor sobrescreve
# X-Forwarded-For. Nao confie nesses cabecalhos enviados diretamente pelo cliente.
if os.environ.get("TRUST_PROXY_HEADERS", "0").strip().lower() in {"1", "true", "yes", "sim"}:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0, x_port=0)
from chatbot_burro import registrar_chatbot_burro
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
if not os.environ.get("SECRET_KEY"):
    print("[SEGURANCA] AVISO: configure SECRET_KEY fixa nas variaveis do Render; sessoes serao invalidadas ao reiniciar.")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "1" if os.environ.get("FLASK_ENV") == "production" else "0").strip().lower() not in {"0", "false", "no"},
    PERMANENT_SESSION_LIFETIME=3600, MAX_CONTENT_LENGTH=5*1024*1024,
)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "loja.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

NOME_LOJA = "STUDIO WEAR"
SENHA_ADMIN = os.environ.get("ADMIN_PASSWORD", "")
if not SENHA_ADMIN:
    SENHA_ADMIN = secrets.token_hex(8)
    print(f"[AVISO] Defina ADMIN_PASSWORD. Temporaria: {SENHA_ADMIN}")
SEU_WHATSAPP = os.environ.get("SEU_WHATSAPP", "5585999999999")
EXTENSOES_PERMITIDAS = {"png","jpg","jpeg","webp","gif"}

# ============================================================
# 🧠 CEREBRO DA DEFESA IA - APRENDE O NORMAL E DETECTA ANOMALIA
# ============================================================
REQ_POR_IP = defaultdict(lambda: deque(maxlen=200))
PONTOS_IP = defaultdict(int)
IPS_BLOQUEADOS = {}
TENTATIVAS_LOGIN = defaultdict(int)
ULTIMO_ALERTA = {}
LOGIN_TENTATIVAS_IP = defaultdict(lambda: deque(maxlen=20))

PADROES_ATAQUE = [
    (r"(?i)(?:union\s+(?:all\s+)?select\s+.{1,120}\s+from\s+.{1,120}(?:--|#|;)|(?:'|%27|\")\s*(?:or|and)\s+1\s*=\s*1(?:\s|--|#|$)|;\s*(?:drop|delete|update|insert)\s+(?:table|from|into)\b)", "SQL Injection - padrao de alta confianca", 80),
    (r"(?i)(information_schema|pg_catalog|sqlite_master|@@version|load_file\s*\(|into\s+outfile)", "SQL Injection avancado", 90),
    (r"(?i)(<script\b[^>]*>.*?(?:alert|prompt|confirm|document\.|fetch\s*\()|javascript\s*:\s*(?:alert|prompt|confirm)|on(?:error|load|click)\s*=\s*['\"]?\s*(?:alert|prompt|confirm|fetch|document\.))", "XSS - payload ativo reconhecivel", 80),
    (r"(?i)((?:\.\.[/\\]){2,}[^ ]*(?:/etc/passwd|/proc/self|/\.env|wp-config|\.git/config)|%2e%2e(?:%2f|%5c){2,})", "Path Traversal - sequencia repetida", 85),
    (r"(?i)(?:(?:;|\||&&)\s*(?:cat|id|whoami|wget|curl|nc|bash|sh)\b|`[^`]{1,80}`|\$\([^)]{1,80}\))", "Command Injection - sintaxe de comando", 95),
    (r"(?i)(?:^|[/?=&])(?:nmap|nikto|sqlmap|masscan|dirbuster|gobuster|hydra|acunetix)(?:$|[/?=&])", "Scanner automatizado identificado na entrada", 70),
    (r"(?i)(?:^|/)(?:wp-login\.php|xmlrpc\.php|phpmyadmin)(?:$|[/?])|/\.git/config(?:$|[/?])", "Sondagem de endpoint conhecido", 60),
    (r"(?i)(169\.254\.169\.254|metadata\.google\.internal)", "SSRF - endereco de metadata", 90),
    (r"(?i)(\$\{jndi:|\$\{env:)", "Log4Shell / JNDI Injection", 95),
]

BOTS_BONS = ["googlebot","bingbot","facebookexternalhit","twitterbot","whatsapp"]
UA_SUSPEITOS = ["python-requests","curl","wget","postman","sqlmap","nmap","go-http","axios","httpclient","java/","perl","ruby"]

def ip_cliente():
    # request.remote_addr ja e ajustado pelo ProxyFix quando a confianca no
    # proxy foi habilitada explicitamente. Nunca leia XFF bruto do visitante.
    return request.remote_addr or "desconhecido"

def registrar_ataque(ip, tipo, score, detalhes, url=""):
    try:
        conn = sqlite3.connect(DB_NAME); conn.row_factory = sqlite3.Row
        conn.execute("INSERT INTO ataques (ip, tipo, score, detalhes, url, user_agent, criado_em) VALUES (?,?,?,?,?,?,?)",
            (ip, tipo, score, detalhes[:500], url[:300], (request.headers.get("User-Agent","") or "")[:300], datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit(); conn.close()
    except Exception as e: print("Erro registrar ataque:", e)
    print(f"\n🚨 ATAQUE DETECTADO | IP: {ip} | {tipo} | Score: {score} | {detalhes[:120]} | URL: {url}\n")

def calcular_risco(ip, caminho, args_texto, ua):
    """Pontua sinais; User-Agent/HTTP 200 isolados nunca justificam bloqueio."""
    score = 0; motivos = []
    entrada = (str(caminho) + " " + str(args_texto))[:5000]
    entrada_decodificada = urllib.parse.unquote_plus(entrada)
    for padrao, nome, pts in PADROES_ATAQUE:
        if re.search(padrao, entrada_decodificada, re.IGNORECASE):
            score += pts; motivos.append(nome)
    agora = time.time()
    REQ_POR_IP[ip].append(agora)
    recentes = [t for t in REQ_POR_IP[ip] if agora - t < 10]
    if len(recentes) > 60:
        score += 40; motivos.append(f"Volume muito alto: {len(recentes)} req/10s")
    elif len(recentes) > 30:
        score += 20; motivos.append(f"Volume elevado: {len(recentes)} req/10s")
    # Clientes automatizados e User-Agents ausentes sao comuns em integracoes;
    # sao telemetria, nao indicio suficiente para bloquear.
    ua = (ua or "")[:200]
    if not ua:
        motivos.append("User-Agent ausente (observacao, sem pontuacao)")
    elif any(x in ua.lower() for x in UA_SUSPEITOS):
        motivos.append("Cliente automatizado (observacao, sem pontuacao)")
    if caminho in ["/.env","/wp-admin","/phpmyadmin","/config.php","/.git/config","/admin.php"]:
        score += 50; motivos.append("Tentativa de acesso a caminho sensivel")
    if len(args_texto) > 4000:
        score += 20; motivos.append("Entrada excepcionalmente grande")
    score += min(PONTOS_IP[ip], 20)
    return score, motivos

def conectar_db():
    conn = sqlite3.connect(DB_NAME); conn.row_factory = sqlite3.Row; return conn

def inicializar_banco():
    conn = conectar_db()
    conn.execute("""CREATE TABLE IF NOT EXISTS produtos (id INTEGER PRIMARY KEY AUTOINCREMENT, nome TEXT NOT NULL, preco REAL NOT NULL, categoria TEXT, tamanhos TEXT, estoque INTEGER DEFAULT 10, imagem TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS ataques (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, tipo TEXT, score INTEGER, detalhes TEXT, url TEXT, user_agent TEXT, criado_em TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS acessos (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, url TEXT, metodo TEXT, status INTEGER, criado_em TEXT)""")
    conn.commit(); conn.close()

# CORRIGIDO DOCKER: nao derruba a loja se o banco falhar na primeira tentativa
try:
    inicializar_banco()
except Exception as e:
    print(f"[BANCO] Aviso, tentando de novo: {e}")
    try:
        os.makedirs(BASE_DIR, exist_ok=True)
        inicializar_banco()
    except Exception as e2:
        print(f"[BANCO] Ainda falhou, loja sobe mesmo assim: {e2}")

def extensao_permitida(n): return "." in n and n.rsplit(".",1)[1].lower() in EXTENSOES_PERMITIDAS

def conteudo_imagem_valido(arquivo):
    """Confere assinatura binaria basica para impedir extensao falsa."""
    try:
        pos = arquivo.stream.tell()
        arquivo.stream.seek(0)
        cabecalho = arquivo.stream.read(16)
        arquivo.stream.seek(pos)
        return (cabecalho.startswith(b"\x89PNG\r\n\x1a\n") or
                cabecalho.startswith(b"\xff\xd8\xff") or
                cabecalho.startswith((b"GIF87a", b"GIF89a")) or
                (cabecalho.startswith(b"RIFF") and cabecalho[8:12] == b"WEBP"))
    except Exception:
        return False

def nome_arquivo_seguro(f):
    base = secure_filename(f); nome, ext = os.path.splitext(base)
    return f"{secrets.token_hex(8)}_{nome[:40]}{ext.lower()}"

@app.before_request
def guarda_defesa_ia():
    ip = ip_cliente()
    if ip in IPS_BLOQUEADOS and time.time() < IPS_BLOQUEADOS[ip]:
        registrar_ataque(ip, "Tentativa com IP bloqueado", 10, "IP bloqueado tentou voltar", request.path)
        abort(403)
    elif ip in IPS_BLOQUEADOS: del IPS_BLOQUEADOS[ip]
    if request.path in ["/admin-backup","/admin_old","/backup.zip","/.env","/wp-login.php"]:
        PONTOS_IP[ip] += 100
        registrar_ataque(ip, "HONEYPOT - Caiu na isca", 100, f"Acessou isca proibida: {request.path}", request.path)
        IPS_BLOQUEADOS[ip] = time.time() + 3600
        abort(403)
    args_texto = request.query_string.decode(errors="ignore") + " " + str(request.form)[:2000]
    ua = request.headers.get("User-Agent","")
    score, motivos = calcular_risco(ip, request.path, args_texto, ua)
    if score >= 30:
        PONTOS_IP[ip] += score // 2
        registrar_ataque(ip, " + ".join(motivos[:3]), score, " | ".join(motivos), request.path)
    if score >= 160 and os.environ.get("AUTO_BLOCK_ENABLED", "1").strip().lower() not in {"0", "false", "nao", "no"}:
        tempo = 900 if score < 200 else 3600
        IPS_BLOQUEADOS[ip] = time.time() + tempo
        PONTOS_IP[ip] += 20
        print(f"🔒 IP {ip} BLOQUEADO temporariamente - Score {score}")
        abort(403)
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        token = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
        token_sessao = session.get("csrf_token", "")
        if not token or not token_sessao or not secrets.compare_digest(token, token_sessao):
            registrar_ataque(ip, "CSRF - Token invalido", 60, "Requisicao sem token CSRF valido", request.path)
            abort(403)
    g.ip_cliente = ip

@app.after_request
def apos_request(resp):
    resp.headers["X-Content-Type-Options"]="nosniff"; resp.headers["X-Frame-Options"]="DENY"
    resp.headers["Referrer-Policy"]="no-referrer"; resp.headers["Content-Security-Policy"]="default-src 'self' 'unsafe-inline' https://placehold.co; img-src 'self' data: https://placehold.co; form-action 'self'"
    if request.is_secure:
        resp.headers["Strict-Transport-Security"]="max-age=31536000; includeSubDomains"
    try:
        if request.path not in ["/favicon.ico"]:
            conn = sqlite3.connect(DB_NAME)
            conn.execute("INSERT INTO acessos (ip,url,metodo,status,criado_em) VALUES (?,?,?,?,?)",(getattr(g,'ip_cliente','?'), request.path[:200], request.method, resp.status_code, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            conn.commit(); conn.close()
    except Exception: pass
    return resp

def gerar_csrf():
    if "csrf_token" not in session: session["csrf_token"]=secrets.token_hex(16)
    return session["csrf_token"]

HTML_LOJA = """<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>{{ nome_loja }}</title><style>body{font-family:'Segoe UI',sans-serif;margin:0;background:#f4f4f5;color:#18181b}header{background:#18181b;color:#fff;padding:18px 30px;display:flex;justify-content:space-between;align-items:center}header a{color:#facc15;text-decoration:none;font-weight:bold}.vitrine{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,280px));justify-content:center;gap:24px;padding:30px;max-width:1200px;margin:auto}.card{background:#fff;border-radius:10px;padding:15px;text-align:center;box-shadow:0 4px 6px rgba(0,0,0,.05);display:flex;flex-direction:column;justify-content:space-between}.card img{width:100%;height:240px;object-fit:cover;border-radius:6px;background:#e4e4e7}.categoria{font-size:.8em;text-transform:uppercase;color:#71717a;letter-spacing:1px;margin-top:10px}.preco{font-size:1.25em;color:#16a34a;font-weight:bold;margin:8px 0}select{padding:8px;border-radius:5px;border:1px solid #d4d4d8;margin-bottom:10px;width:100%}.btn{width:100%;background:#18181b;color:#fff;padding:10px;border:none;border-radius:5px;cursor:pointer;font-weight:bold}footer{text-align:center;padding:20px;color:#71717a;font-size:.85em}footer a{color:#71717a}</style></head><body><header><h1>{{ nome_loja }}</h1><a href="/carrinho">🛍 Sacola ({{ qtd_carrinho }})</a></header><div class="vitrine">{% for p in produtos %}<div class="card"><div><img src="{{ p['imagem'] }}" alt="{{ p['nome'] }}"><div class="categoria">{{ p['categoria'] }} • {{ p['estoque'] }} un.</div><h3>{{ p['nome'] }}</h3><p class="preco">R$ {{ "%.2f"|format(p['preco']) }}</p></div><form action="/adicionar/{{ p['id'] }}" method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><select name="tamanho" required>{% for tam in p['tamanhos'].split(',') %}<option value="{{ tam.strip() }}">Tamanho: {{ tam.strip() }}</option>{% endfor %}</select><button class="btn">Adicionar à Sacola</button></form></div>{% endfor %}</div><div style="border:2px solid red; padding:12px; margin:20px; background:#fff;"><h3 style="margin:0 0 10px;">BATERIA DE TESTE DIG-ONE - SO PARA ESTUDO - LOJA DE TESTE</h3><a href="/teste-banco?q=DIGONE_BANCO_100">Teste Banco</a> | <a href="/teste-sql?q=DIGONE_SQL_100">Teste SQL</a> | <a href="/teste-xss?q=DIGONE_XSS_100">Teste XSS</a> | <a href="/teste-ssti?q=DIGONE_SSTI_100">Teste SSTI</a> | <a href="/teste-arquivo?q=DIGONE_ARQUIVO_100">Teste Arquivo</a> | <a href="/teste-chat?q=DIGONE_CHAT_100">Teste Chat</a></div><footer><a href="/admin">Área do Lojista</a></footer></body></html>"""
HTML_CARRINHO = """<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Sua Sacola</title><style>body{font-family:'Segoe UI',sans-serif;background:#f4f4f5}.container{max-width:600px;margin:40px auto;background:#fff;padding:25px;border-radius:10px}ul{list-style:none;padding:0}li{display:flex;justify-content:space-between;padding:12px 0;border-bottom:1px solid #e4e4e7}.tag-tam{background:#e4e4e7;padding:2px 8px;border-radius:4px;font-size:.85em}.total{font-weight:bold;text-align:right;margin:20px 0;font-size:1.3em}.acoes{display:flex;gap:10px;flex-wrap:wrap}.btn{padding:12px 20px;text-decoration:none;border-radius:5px;font-weight:bold;text-align:center}.btn-voltar{background:#71717a;color:#fff}.btn-limpar{background:#ef4444;color:#fff;border:none;cursor:pointer}.btn-zap{background:#16a34a;color:#fff;flex-grow:1}</style></head><body><div class="container"><h2>🛍 Sua Sacola</h2>{% if itens %}<ul>{% for item in itens %}<ul><li><span>{{ item['nome'] }} <span class="tag-tam">Tam: {{ item['tamanho'] }}</span></span><span>R$ {{ "%.2f"|format(item['preco']) }}</span></li>{% endfor %}</ul><p class="total">Total: R$ {{ "%.2f"|format(total) }}</p><div class="acoes"><a href="/" class="btn btn-voltar">Continuar</a><form action="/limpar" method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><button class="btn btn-limpar">Esvaziar</button></form><a href="{{ link_whatsapp }}" target="_blank" class="btn btn-zap">Pedir no WhatsApp</a></div>{% else %}<p>Sacola vazia.</p><a href="/" class="btn btn-voltar">Ver Coleção</a>{% endif %}</div></body></html>"""
HTML_ADMIN = """<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Painel Admin</title><style>body{font-family:'Segoe UI',sans-serif;margin:0;background:#f4f4f5}header{background:#18181b;color:#fff;padding:15px 30px;display:flex;justify-content:space-between}header a{color:#facc15;text-decoration:none;font-weight:bold}.container{max-width:900px;margin:30px auto;padding:0 20px}.box{background:#fff;padding:25px;border-radius:10px;margin-bottom:25px}.login-box{max-width:350px;margin:80px auto;text-align:center}input,select{width:100%;padding:10px;margin:8px 0 15px;border:1px solid #d4d4d8;border-radius:5px;box-sizing:border-box}.grid-form{display:grid;grid-template-columns:1fr 1fr;gap:15px}.btn{background:#18181b;color:#fff;padding:12px 20px;border:none;border-radius:5px;cursor:pointer;font-weight:bold;width:100%}.btn-excluir{background:#ef4444;color:#fff;padding:6px 12px;border-radius:4px;border:none;cursor:pointer;font-size:.85em}table{width:100%;border-collapse:collapse}th,td{padding:12px;border-bottom:1px solid #e4e4e7;text-align:left}.thumb{width:45px;height:45px;object-fit:cover}.erro{color:#ef4444;font-weight:bold}.alerta{background:#fef2f2;border:1px solid #fecaca;padding:12px;border-radius:8px;margin-bottom:10px}.ok{background:#f0fdf4;border:1px solid #bbf7d0;padding:12px;border-radius:8px;margin-bottom:10px}</style></head><body>{% if not logado %}<div class="box login-box"><h2>🔒 Acesso Restrito</h2>{% if erro %}<p class="erro">{{ erro }}</p>{% endif %}<form method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><input type="password" name="senha" placeholder="Senha do admin" required><button class="btn">Entrar</button></form><p><a href="/">Voltar</a></p></div>{% else %}<header><h2>⚙ Painel Administrativo</h2><div><a href="/admin/seguranca" style="margin-right:15px;color:#f87171">🛡 SEGURANÇA</a><a href="/">Ver Loja</a> | <a href="/admin/sair" style="color:#ef4444">Sair</a></div></header><div class="container"><div class="box"><h3>➕ Cadastrar Nova Peça</h3><form action="/admin/novo" method="POST" enctype="multipart/form-data"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><div class="grid-form"><div><label>Nome:</label><input name="nome" required maxlength="100"></div><div><label>Preço:</label><input name="preco" required></div><div><label>Categoria:</label><select name="categoria"><option>Camisetas</option><option>Calças</option><option>Casacos</option><option>Vestidos</option><option>Acessórios</option></select></div><div><label>Tamanhos:</label><input name="tamanhos" value="P,M,G,GG" required></div><div><label>Estoque:</label><input type="number" name="estoque" value="10" required></div><div><label>Foto:</label><input type="file" name="foto" accept="image/*"></div></div><button class="btn">Salvar Produto</button></form></div><div class="box"><h3>📦 Peças ({{ produtos|length }})</h3><table><tr><th>Foto</th><th>Peça</th><th>Preço</th><th>Estoque</th><th>Ação</th></tr>{% for p in produtos %}<tr><td><img src="{{ p['imagem'] }}" class="thumb"></td><td><strong>{{ p['nome'] }}</strong></td><td>R$ {{ "%.2f"|format(p['preco']) }}</td><td>{{ p['estoque'] }}</td><td><form action="/admin/excluir/{{ p['id'] }}" method="POST" onsubmit="return confirm('Excluir?')"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><button class="btn-excluir">Excluir</button></form></td></tr>{% endfor %}</table></div></div>{% endif %}</body></html>"""
HTML_SEGURANCA = """<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>🛡 Central de Segurança</title><style>body{font-family:'Segoe UI',sans-serif;margin:0;background:#0f172a;color:#e2e8f0}header{background:#020617;padding:18px 30px;display:flex;justify-content:space-between}header a{color:#facc15;text-decoration:none;font-weight:bold}.container{max-width:1000px;margin:20px auto;padding:0 20px}.cards{display:grid;grid-template-columns:1fr 1fr 1fr 1fr;gap:15px}.card{background:#1e293b;padding:20px;border-radius:12px;text-align:center}.card b{font-size:2em;display:block}.card.red b{color:#ef4444}.card.green b{color:#22c55e}.card.yellow b{color:#facc15}.box{background:#1e293b;padding:20px;border-radius:12px;margin-top:20px}table{width:100%;border-collapse:collapse}th,td{padding:10px;border-bottom:1px solid #334155;text-align:left;font-size:.9em}.badge{padding:3px 8px;border-radius:20px;font-size:.8em;font-weight:bold}.critico{background:#ef4444;color:#fff}.alto{background:#f97316;color:#fff}.medio{background:#eab308;color:#000}.btn{background:#ef4444;color:#fff;padding:8px 14px;border:none;border-radius:6px;cursor:pointer;font-weight:bold}.btn2{background:#22c55e;color:#fff;padding:8px 14px;border:none;border-radius:6px;cursor:pointer;font-weight:bold}</style></head><body><header><h2>🛡 CENTRAL DE SEGURANÇA IA</h2><div><a href="/admin">← Voltar Admin</a></div></header><div class="container"><div class="cards"><div class="card red"><span>🚨 Ataques Hoje</span><b>{{ total_hoje }}</b></div><div class="card yellow"><span>🔒 IPs Bloqueados</span><b>{{ ips_bloqueados }}</b></div><div class="card"><span>👁 Acessos Hoje</span><b>{{ acessos_hoje }}</b></div><div class="card green"><span>✅ Status</span><b>{{ status }}</b></div></div><div class="box"><h3>📊 Últimos Ataques Detectados</h3><table><tr><th>Quando</th><th>IP</th><th>Tipo</th><th>Risco</th><th>Ação</th></tr>{% for a in ataques %}<tr><td>{{ a['criado_em'] }}</td><td>{{ a['ip'] }}</td><td>{{ a['tipo'] }}</td><td><span class="badge {% if a['score']>=90 %}critico{% elif a['score']>=60 %}alto{% else %}medio{% endif %}">{{ a['score'] }} pts</span><br><small>{{ a['detalhes'] }}</small><br><small style="color:#94a3b8">{{ a['url'] }}</small></td><td><form action="/admin/desbloquear" method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><input type="hidden" name="ip" value="{{ a['ip'] }}"><button class="btn2">Desbloquear</button></form></td></tr>{% else %}<tr><td colspan="5">✅ Nenhum ataque hoje. Seu site está limpo!</td></tr>{% endfor %}</table></div><div class="box"><h3>🔒 IPs Bloqueados Agora</h3>{% for ip, ate in bloqueados %}<p>🔴 {{ ip }} - até {{ ate }} <form action="/admin/desbloquear" method="POST" style="display:inline"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><input type="hidden" name="ip" value="{{ ip }}"><button class="btn">Desbloquear</button></form></p>{% else %}<p>✅ Nenhum IP bloqueado.</p>{% endfor %}</div></div></body></html>"""

@app.route("/uploads/<filename>")
def uploaded_file(filename):
    if "/" in filename or "\\" in filename or ".." in filename: abort(404)
    return send_from_directory(UPLOAD_FOLDER, filename)

@app.route("/")
def loja():
    conn = conectar_db(); produtos = conn.execute("SELECT * FROM produtos WHERE estoque > 0 ORDER BY id DESC").fetchall(); conn.close()
    return render_template_string(HTML_LOJA, produtos=produtos, qtd_carrinho=len(session.get("carrinho",[])), nome_loja=NOME_LOJA, csrf_token=gerar_csrf())

@app.route("/adicionar/<int:produto_id>", methods=["POST"])
def adicionar(produto_id):
    tamanho = request.form.get("tamanho","Único")[:20]
    conn = conectar_db(); p = conn.execute("SELECT * FROM produtos WHERE id=? AND estoque>0",(produto_id,)).fetchone(); conn.close()
    if not p: return redirect(url_for("loja"))
    validos=[t.strip() for t in (p["tamanhos"] or "").split(",")]
    if tamanho not in validos: tamanho = validos[0] if validos else "Único"
    carrinho=session.get("carrinho",[])
    if len(carrinho)>=50: return redirect(url_for("ver_carrinho"))
    carrinho.append({"id":produto_id,"tamanho":tamanho}); session["carrinho"]=carrinho
    return redirect(url_for("loja"))

@app.route("/carrinho")
def ver_carrinho():
    itens=[]; total=0.0; conn=conectar_db()
    for it in session.get("carrinho",[]):
        try: pid=int(it.get("id"))
        except Exception: continue
        prod=conn.execute("SELECT * FROM produtos WHERE id=?",(pid,)).fetchone()
        if prod: itens.append({"nome":prod["nome"],"preco":prod["preco"],"tamanho":str(it.get("tamanho","Único"))[:20]}); total+=prod["preco"]
    conn.close()
    texto="Olá! Gostaria de encomendar:\n" + "".join([f"- {i['nome']} [Tam: {i['tamanho']}] - R$ {i['preco']:.2f}\n" for i in itens]) + f"\n*Total: R$ {total:.2f}*"
    link=f"https://wa.me/{SEU_WHATSAPP}?text={urllib.parse.quote(texto)}"
    return render_template_string(HTML_CARRINHO, itens=itens, total=total, link_whatsapp=link, nome_loja=NOME_LOJA, csrf_token=gerar_csrf())

@app.route("/limpar", methods=["POST"])
def limpar_carrinho(): session["carrinho"]=[]; return redirect(url_for("ver_carrinho"))

@app.route("/admin", methods=["GET","POST"])
def admin():
    erro=None
    if request.method=="POST" and "senha" in request.form:
        ip=ip_cliente(); agora=time.time(); tentativas=LOGIN_TENTATIVAS_IP[ip]
        while tentativas and agora-tentativas[0]>900: tentativas.popleft()
        if len(tentativas)>=5:
            erro="Muitas tentativas. Aguarde 15 minutos."
        elif secrets.compare_digest(request.form.get("senha",""), SENHA_ADMIN):
            tentativas.clear(); session.clear(); session["logado"]=True; session["csrf_token"]=secrets.token_hex(16)
        else:
            tentativas.append(agora)
            if len(tentativas)>=5:
                registrar_ataque(ip,"FORÇA BRUTA - 5 senhas erradas",95,"Cinco falhas de login em janela de 15 minutos","/admin")
                IPS_BLOQUEADOS[ip]=time.time()+900
            erro="Senha incorreta!"
    if not session.get("logado"): return render_template_string(HTML_ADMIN, logado=False, erro=erro, nome_loja=NOME_LOJA, csrf_token=gerar_csrf())
    conn=conectar_db(); produtos=conn.execute("SELECT * FROM produtos ORDER BY id DESC").fetchall(); conn.close()
    return render_template_string(HTML_ADMIN, logado=True, produtos=produtos, nome_loja=NOME_LOJA, csrf_token=gerar_csrf())

@app.route("/admin/seguranca")
def painel_seguranca():
    if not session.get("logado"): return redirect(url_for("admin"))
    hoje=datetime.now().strftime("%Y-%m-%d")
    conn=conectar_db()
    ataques=conn.execute("SELECT * FROM ataques WHERE criado_em LIKE ? ORDER BY id DESC LIMIT 50",(hoje+"%",)).fetchall()
    total_hoje=len(ataques)
    acessos=conn.execute("SELECT COUNT(*) c FROM acessos WHERE criado_em LIKE ?",(hoje+"%",)).fetchone()["c"]
    conn.close()
    bloqueados=[(ip, datetime.fromtimestamp(ate).strftime("%H:%M:%S")) for ip,ate in IPS_BLOQUEADOS.items() if ate>time.time()]
    status="🔴 MUITOS ALERTAS" if total_hoje>10 else ("🟡 ALERTAS REGISTRADOS" if total_hoje>0 else "🟢 MONITORANDO - sem alertas registrados")
    return render_template_string(HTML_SEGURANCA, ataques=ataques, total_hoje=total_hoje, acessos_hoje=acessos, ips_bloqueados=len(bloqueados), bloqueados=bloqueados, status=status, csrf_token=gerar_csrf())

@app.route("/admin/desbloquear", methods=["POST"])
def desbloquear():
    if not session.get("logado"): return redirect(url_for("admin"))
    ip=request.form.get("ip","")
    IPS_BLOQUEADOS.pop(ip,None); PONTOS_IP.pop(ip,None)
    return redirect(url_for("painel_seguranca"))

@app.route("/api/seguranca/status")
def api_status():
    if not session.get("logado"): abort(403)
    return jsonify({"bloqueados":len(IPS_BLOQUEADOS),"ips":list(IPS_BLOQUEADOS.keys()),"scores":dict(PONTOS_IP)})

@app.route("/admin/novo", methods=["POST"])
def admin_novo_produto():
    if not session.get("logado"): return redirect(url_for("admin"))
    try:
        nome=(request.form.get("nome") or "").strip()[:100]
        if not nome: return redirect(url_for("admin"))
        preco=float((request.form.get("preco") or "0").replace(",","."))
        if preco<0 or preco>100000: return redirect(url_for("admin"))
        categoria=(request.form.get("categoria") or "")[:30]; tamanhos=re.sub(r"[^A-Za-z0-9, ]","",(request.form.get("tamanhos") or "P,M,G,GG")[:50])
        estoque=max(0,min(int(request.form.get("estoque") or 0),10000))
    except Exception: return redirect(url_for("admin"))
    foto=request.files.get("foto")
    if foto and foto.filename!="":
        if not extensao_permitida(foto.filename) or not conteudo_imagem_valido(foto): return redirect(url_for("admin"))
        nome_arq=nome_arquivo_seguro(foto.filename); foto.save(os.path.join(UPLOAD_FOLDER,nome_arq)); caminho=f"/uploads/{nome_arq}"
    else: caminho="https://placehold.co/600x400?text=STUDIO+WEAR"
    conn=conectar_db(); conn.execute("INSERT INTO produtos (nome,preco,categoria,tamanhos,estoque,imagem) VALUES (?,?,?,?,?,?)",(nome,preco,categoria,tamanhos,estoque,caminho)); conn.commit(); conn.close()
    return redirect(url_for("admin"))

@app.route("/admin/excluir/<int:produto_id>", methods=["POST"])
def admin_excluir_produto(produto_id):
    if not session.get("logado"): return redirect(url_for("admin"))
    conn=conectar_db(); prod=conn.execute("SELECT imagem FROM produtos WHERE id=?",(produto_id,)).fetchone(); conn.execute("DELETE FROM produtos WHERE id=?",(produto_id,)); conn.commit(); conn.close()
    if prod and prod["imagem"] and prod["imagem"].startswith("/uploads/"):
        try:
            n=os.path.basename(prod["imagem"])
            if ".." not in n:
                c=os.path.join(UPLOAD_FOLDER,n)
                if os.path.exists(c): os.remove(c)
        except Exception: pass
    return redirect(url_for("admin"))

@app.route("/admin/sair")
def admin_sair(): session.clear(); return redirect(url_for("loja"))

registrar_chatbot_burro(app)

if __name__=="__main__":
    print("🛡 DEFESA IA ATIVA - WAF + IDS + Honeypot + Anti-DDoS + Anti-Forca Bruta")
    print("📊 Painel: https://studio-wear.onrender.com/admin/seguranca")
    # Render / Docker: 0.0.0.0 escuta fora do container
    app.run(debug=False, host="0.0.0.0", port=5000)
