import base64
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import date, datetime, timedelta
from functools import wraps
from urllib.parse import urlparse

import click
import requests
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, send_from_directory, session, url_for)
from jinja2 import DictLoader
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "portal.db"))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
ALLOWED_EXT = {"png", "jpg", "jpeg", "pdf"}
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],  # obrigatório: texto longo e aleatório
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,   # comprovantes de até 5 MB
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",  # ligue em produção (HTTPS)
)

STATUS = {
    "open": ("Pendente", "bg-sky-100 text-sky-800"),
    "overdue": ("Em atraso", "bg-red-100 text-red-800"),
    "awaiting": ("Aguardando aprovação", "bg-amber-100 text-amber-800"),
    "paid": ("Paga", "bg-emerald-100 text-emerald-800"),
}
USER_STATUS = {"pending": "Aguardando aprovação", "active": "Ativo", "blocked": "Bloqueado"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    phone TEXT,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'client',
    status TEXT NOT NULL DEFAULT 'pending',
    plan TEXT,
    plan_price_cents INTEGER,
    due_day INTEGER,
    billing_start TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    description TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    due_date TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    proof TEXT,
    reject_reason TEXT,
    paid_at TEXT,
    period TEXT
);
CREATE TABLE IF NOT EXISTS passkeys (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT UNIQUE NOT NULL,
    public_key TEXT NOT NULL,
    alg INTEGER NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    # atualiza bancos criados em versões anteriores
    for table, column, kind in (("users", "plan_price_cents", "INTEGER"), ("users", "due_day", "INTEGER"),
                                ("users", "billing_start", "TEXT"), ("invoices", "period", "TEXT")):
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_invoice_period ON invoices(user_id, period) "
                 "WHERE period IS NOT NULL")
    conn.commit()
    conn.close()


init_db()


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def now():
    return datetime.now().isoformat(timespec="seconds")


# ---------- segurança ----------

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def verify_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        if not expected or not secrets.compare_digest(sent.encode(), expected.encode()):
            abort(400)


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    return db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def login_required(role="client"):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            user = current_user()
            login_url = url_for("login")
            if user is None or (role is not None and user["role"] != role):
                return redirect(login_url)
            if user["status"] != "active":
                session.clear()
                flash("Seu acesso não está liberado. Fale com o suporte.")
                return redirect(login_url)
            g.user = user
            return view(*args, **kwargs)
        return wrapper
    return decorator


# ---------- utilidades ----------

def notify_admin(text):
    token = os.environ.get("TELEGRAM_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        app.logger.warning("Telegram não configurado; aviso não enviado: %s", text)
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data={"chat_id": chat_id, "text": text},
            timeout=10,
        )
    except requests.RequestException:
        app.logger.exception("Falha ao enviar aviso no Telegram")


def brl(cents):
    texto = f"{cents / 100:,.2f}"
    return "R$ " + texto.replace(",", "X").replace(".", ",").replace("X", ".")


def fmt_date(value):
    return date.fromisoformat(value).strftime("%d/%m/%Y")


def parse_amount(text):
    text = text.strip()
    value = float(text.replace(".", "").replace(",", ".")) if "," in text else float(text)
    if value <= 0:
        raise ValueError("Valor precisa ser maior que zero.")
    return round(value * 100)


def save_proof(file):
    if not file or not file.filename:
        return None
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED_EXT:
        raise ValueError("Envie o comprovante em PNG, JPG ou PDF.")
    name = f"{uuid.uuid4().hex}.{ext}"
    file.save(os.path.join(UPLOAD_DIR, name))
    return name


def invoice_item(inv):
    key = inv["status"]
    if key == "open" and inv["due_date"] < date.today().isoformat():
        key = "overdue"
    label, cls = STATUS[key]
    return {"inv": inv, "key": key, "label": label, "cls": cls}


def get_invoice(iid):
    inv = db().execute("SELECT * FROM invoices WHERE id = ?", (iid,)).fetchone()
    if inv is None:
        abort(404)
    return inv


# ---------- templates ----------

TEMPLATES = {
    "layout.html": """<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block title %}Portal{% endblock %} · Portal do Assinante</title>
<script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-100 min-h-screen text-slate-800 antialiased">
<header class="bg-slate-900 text-white">
  <div class="max-w-5xl mx-auto px-4 py-4 flex items-center justify-between">
    <a href="{{ url_for('index') }}" class="font-bold tracking-tight">Portal do Assinante</a>
    {% if session.get('uid') %}<div class="flex items-center gap-4"><a href="{{ url_for('seguranca') }}" class="text-sm text-slate-300 hover:text-white">Rosto/digital</a><a href="{{ url_for('logout') }}" class="text-sm text-slate-300 hover:text-white">Sair</a></div>{% endif %}
  </div>
</header>
<main class="max-w-5xl mx-auto px-4 py-8">
  {% for m in get_flashed_messages() %}
  <div class="mb-6 rounded-xl bg-indigo-50 text-indigo-900 px-4 py-3 text-sm">{{ m }}</div>
  {% endfor %}
  {% block content %}{% endblock %}
</main>
</body>
</html>""",

    "passkey_js.html": """<script>
const PK = (() => {
  const dec = s => {
    s = s.replaceAll('-', '+').replaceAll('_', '/');
    s += '='.repeat((4 - s.length % 4) % 4);
    return Uint8Array.from(atob(s), c => c.charCodeAt(0)).buffer;
  };
  const enc = buf => {
    let s = '';
    new Uint8Array(buf).forEach(x => { s += String.fromCharCode(x); });
    return btoa(s).replaceAll('+', '-').replaceAll('/', '_').split('=')[0];
  };
  const supported = !!(window.PublicKeyCredential && window.isSecureContext);
  async function post(url, fields) {
    const fd = new FormData();
    fd.append('csrf_token', '{{ csrf_token() }}');
    for (const k in (fields || {})) fd.append(k, fields[k]);
    const r = await fetch(url, {method: 'POST', body: fd, credentials: 'same-origin'});
    let data = {};
    try { data = await r.json(); } catch (e) {}
    if (!r.ok || !data.ok) throw new Error(data.error || 'Não foi possível concluir. Tente de novo.');
    return data;
  }
  async function register() {
    const o = (await post('{{ url_for("pk_reg_options") }}')).options;
    o.challenge = dec(o.challenge);
    o.user.id = dec(o.user.id);
    (o.excludeCredentials || []).forEach(c => { c.id = dec(c.id); });
    const cred = await navigator.credentials.create({publicKey: o});
    return post('{{ url_for("pk_reg_verify") }}', {credential: JSON.stringify({
      id: cred.id,
      response: {
        clientDataJSON: enc(cred.response.clientDataJSON),
        attestationObject: enc(cred.response.attestationObject)
      }
    })});
  }
  async function login() {
    const o = (await post('{{ url_for("pk_login_options") }}')).options;
    o.challenge = dec(o.challenge);
    const cred = await navigator.credentials.get({publicKey: o});
    const r = cred.response;
    return post('{{ url_for("pk_login_verify") }}', {credential: JSON.stringify({
      id: cred.id,
      response: {
        clientDataJSON: enc(r.clientDataJSON),
        authenticatorData: enc(r.authenticatorData),
        signature: enc(r.signature),
        userHandle: r.userHandle ? enc(r.userHandle) : null
      }
    })});
  }
  async function run(btn, fn, ok) {
    const msg = document.getElementById('pk-msg');
    msg.classList.add('hidden');
    btn.disabled = true;
    try {
      ok(await fn());
    } catch (e) {
      msg.textContent = e.name === 'NotAllowedError'
        ? 'Cancelado ou não autorizado neste aparelho. Tente de novo.'
        : (e.message || 'Não foi possível concluir.');
      msg.classList.remove('hidden');
      btn.disabled = false;
    }
  }
  return {supported, register, login, run};
})();
</script>""",

    "cadastro_bio.html": """{% extends "layout.html" %}
{% block title %}Cadastro enviado{% endblock %}
{% block content %}
<div class="max-w-md mx-auto bg-white rounded-2xl shadow-sm p-6 sm:p-8">
  <h1 class="text-2xl font-bold">Cadastro enviado!</h1>
  <p class="mt-2 text-slate-600">Você poderá entrar assim que o seu acesso for liberado.</p>
  <div id="pk-box" class="hidden mt-6 border-t pt-6">
    <h2 class="font-semibold">Quer entrar mais rápido?</h2>
    <p class="text-sm text-slate-600 mt-1">Ative o login com rosto ou digital deste aparelho. O site não guarda foto nem dados do seu rosto: quem reconhece você é o próprio aparelho. É opcional.</p>
    <button type="button" id="pk-reg" class="mt-4 w-full rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white py-3 font-semibold">Ativar rosto ou digital</button>
  </div>
  <p id="pk-msg" class="hidden mt-3 text-sm text-red-600"></p>
  <p id="pk-ok" class="hidden mt-4 rounded-lg bg-emerald-50 text-emerald-800 text-sm px-4 py-3">Pronto! Depois que o seu acesso for liberado, você poderá entrar com rosto ou digital.</p>
  <a href="{{ url_for('login') }}" class="block mt-6 text-center text-sm text-indigo-600 font-medium">Ir para o login</a>
</div>
{% include "passkey_js.html" %}
<script>
if (PK.supported) document.getElementById('pk-box').classList.remove('hidden');
document.getElementById('pk-reg').addEventListener('click', e => PK.run(e.currentTarget, PK.register, () => {
  document.getElementById('pk-box').classList.add('hidden');
  document.getElementById('pk-ok').classList.remove('hidden');
}));
</script>
{% endblock %}""",

    "seguranca.html": """{% extends "layout.html" %}
{% block title %}Rosto ou digital{% endblock %}
{% block content %}
<div class="max-w-lg mx-auto bg-white rounded-2xl shadow-sm p-6 sm:p-8">
  <h1 class="text-2xl font-bold">Entrar com rosto ou digital</h1>
  <p class="text-sm text-slate-600 mt-2">Cadastre este aparelho para entrar sem digitar a senha. O site não guarda foto nem dados do seu rosto ou digital: o reconhecimento é feito pelo próprio aparelho. Você pode cadastrar mais de um aparelho e continua podendo entrar com e-mail e senha.</p>
  <ul class="mt-6 divide-y">
    {% for k in keys %}
    <li class="py-3 flex items-center justify-between gap-3">
      <div><p class="font-medium">{{ k['name'] }}</p><p class="text-xs text-slate-500">Cadastrado em {{ k['created'] }}</p></div>
      <form method="post" action="{{ url_for('pk_remove', pid=k['id']) }}" onsubmit="return confirm('Remover este aparelho?')">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="text-sm text-red-600 hover:underline">Remover</button>
      </form>
    </li>
    {% else %}
    <li class="py-3 text-sm text-slate-500">Nenhum aparelho cadastrado ainda.</li>
    {% endfor %}
  </ul>
  <button type="button" id="pk-reg" class="hidden mt-6 w-full rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white py-3 font-semibold">Cadastrar este aparelho</button>
  <p id="pk-msg" class="hidden mt-3 text-sm text-red-600"></p>
  <p id="pk-unsupported" class="hidden mt-6 text-sm text-slate-500">Este navegador ou endereço não permite o cadastro. Abra o site pelo endereço https e em um aparelho com rosto, digital ou senha de tela.</p>
</div>
{% include "passkey_js.html" %}
<script>
if (PK.supported) document.getElementById('pk-reg').classList.remove('hidden');
else document.getElementById('pk-unsupported').classList.remove('hidden');
document.getElementById('pk-reg').addEventListener('click', e => PK.run(e.currentTarget, PK.register, () => location.reload()));
</script>
{% endblock %}""",

    "login.html": """{% extends "layout.html" %}
{% block title %}Entrar{% endblock %}
{% block content %}
<div class="max-w-md mx-auto bg-white rounded-2xl shadow-sm p-6 sm:p-8">
  <h1 class="text-2xl font-bold">Entrar na sua conta</h1>
  <form method="post" class="mt-6 space-y-4">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <input name="email" type="email" required placeholder="E-mail" class="w-full rounded-lg border-slate-300 px-4 py-3">
    <input name="password" type="password" required placeholder="Senha" class="w-full rounded-lg border-slate-300 px-4 py-3">
    <button class="w-full rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white py-3 font-semibold">Entrar</button>
  </form>
  <div id="pk-box" class="hidden mt-4">
    <div class="flex items-center gap-3 text-xs text-slate-400"><span class="flex-1 border-t"></span>ou<span class="flex-1 border-t"></span></div>
    <button type="button" id="pk-login" class="mt-4 w-full rounded-lg border border-slate-300 hover:bg-slate-50 py-3 font-semibold">Entrar com rosto ou digital</button>
  </div>
  <p id="pk-msg" class="hidden mt-3 text-sm text-red-600 text-center"></p>
  <p class="text-sm text-center text-slate-500 mt-6">Ainda não tem conta? <a href="{{ url_for('cadastro') }}" class="text-indigo-600 font-medium">Cadastre-se</a></p>
</div>
{% include "passkey_js.html" %}
<script>
if (PK.supported) document.getElementById('pk-box').classList.remove('hidden');
document.getElementById('pk-login').addEventListener('click', e => PK.run(e.currentTarget, PK.login, d => { location.href = d.next; }));
</script>
{% endblock %}""",

    "cadastro.html": """{% extends "layout.html" %}
{% block title %}Cadastro{% endblock %}
{% block content %}
<div class="max-w-md mx-auto bg-white rounded-2xl shadow-sm p-6 sm:p-8">
  <h1 class="text-2xl font-bold">Criar conta</h1>
  <p class="text-sm text-slate-500 mt-1">Depois do cadastro, a liberação é feita por nós.</p>
  <form method="post" class="mt-6 space-y-4">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <input name="name" required placeholder="Nome completo" class="w-full rounded-lg border-slate-300 px-4 py-3">
    <input name="email" type="email" required placeholder="E-mail" class="w-full rounded-lg border-slate-300 px-4 py-3">
    <input name="phone" required placeholder="WhatsApp com DDD" class="w-full rounded-lg border-slate-300 px-4 py-3">
    <input name="password" type="password" minlength="8" required placeholder="Senha (mínimo 8 caracteres)" class="w-full rounded-lg border-slate-300 px-4 py-3">
    <button class="w-full rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white py-3 font-semibold">Cadastrar</button>
  </form>
  <p class="text-sm text-center text-slate-500 mt-6">Já tem conta? <a href="{{ url_for('login') }}" class="text-indigo-600 font-medium">Entrar</a></p>
</div>
{% endblock %}""",

    "painel.html": """{% extends "layout.html" %}
{% block title %}Minhas faturas{% endblock %}
{% block content %}
<h1 class="text-2xl font-bold">Olá, {{ user.name.split()[0] }}</h1>
<p class="text-slate-500 mb-6">Suas faturas, o que já foi pago e o que está pendente.</p>

<div class="grid sm:grid-cols-3 gap-4 mb-8">
  <div class="bg-white rounded-2xl p-5 shadow-sm">
    <p class="text-sm text-slate-500">Em aberto</p>
    <p class="text-2xl font-bold">{{ open_total|brl }}</p>
  </div>
  <div class="bg-white rounded-2xl p-5 shadow-sm">
    <p class="text-sm text-slate-500">Seu plano</p>
    <p class="text-2xl font-bold">{{ user.plan or 'A definir' }}</p>
    {% if user.plan_price_cents %}<p class="text-sm text-slate-500 mt-1">{{ user.plan_price_cents|brl }} por mês{% if user.due_day %} · vence todo dia {{ user.due_day }}{% endif %}</p>{% endif %}
  </div>
  <div class="bg-white rounded-2xl p-5 shadow-sm">
    <p class="text-sm text-slate-500">Próxima cobrança</p>
    {% if nxt %}
    <p class="text-2xl font-bold">{{ nxt.due|fdate }}</p>
    <p class="text-sm mt-1 {{ 'text-red-700' if nxt.key == 'overdue' else 'text-slate-500' }}">
      {{ nxt.amount|brl }} ·
      {% if nxt.key == 'awaiting' %}pagamento aguardando aprovação
      {% elif nxt.days < 0 %}em atraso há {{ -nxt.days }} dia(s)
      {% elif nxt.days == 0 %}vence hoje
      {% elif nxt.days == 1 %}vence amanhã
      {% else %}em {{ nxt.days }} dias{% endif %}
    </p>
    {% if nxt.forecast %}<p class="text-xs text-slate-400 mt-1">A fatura aparece aqui até 10 dias antes.</p>{% endif %}
    {% else %}
    <p class="text-2xl font-bold">—</p>
    <p class="text-sm text-slate-500 mt-1">Nenhuma cobrança prevista.</p>
    {% endif %}
  </div>
</div>

<div class="space-y-4">
{% for i in items %}{% set inv = i.inv %}
  <div class="bg-white rounded-2xl p-5 shadow-sm">
    <div class="flex flex-wrap items-start justify-between gap-3">
      <div>
        <p class="font-semibold">{{ inv.description }}</p>
        <p class="text-sm text-slate-500">Vencimento: {{ inv.due_date|fdate }}</p>
      </div>
      <div class="text-right">
        <p class="font-bold">{{ inv.amount_cents|brl }}</p>
        <span class="inline-block mt-1 text-xs font-medium px-2.5 py-1 rounded-full {{ i.cls }}">{{ i.label }}</span>
      </div>
    </div>
    {% if inv.reject_reason and i.key in ('open', 'overdue') %}
    <p class="mt-3 text-sm text-red-700">Pagamento não localizado: {{ inv.reject_reason }}</p>
    {% endif %}
    {% if i.key in ('open', 'overdue') %}
    <form method="post" action="{{ url_for('ja_paguei', iid=inv.id) }}" enctype="multipart/form-data" class="mt-4 flex flex-col sm:flex-row gap-3">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <input type="file" name="comprovante" accept=".png,.jpg,.jpeg,.pdf" class="text-sm">
      <button class="rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white px-5 py-2.5 font-semibold">Já paguei</button>
    </form>
    {% endif %}
  </div>
{% else %}
  <p class="text-slate-500">Nenhuma fatura por enquanto.</p>
{% endfor %}
</div>
{% endblock %}""",

    "admin_home.html": """{% extends "layout.html" %}
{% block title %}Administração{% endblock %}
{% block content %}
<h1 class="text-2xl font-bold mb-6">Painel do administrador</h1>

<section class="grid grid-cols-2 lg:grid-cols-3 gap-4 mb-4">
  <div class="bg-white rounded-2xl p-5 shadow-sm">
    <p class="text-sm text-slate-500">Clientes ativos</p>
    <p class="text-2xl font-bold">{{ stats.active }}</p>
    <p class="text-xs text-slate-400 mt-1">{{ pending|length }} cadastro(s) aguardando</p>
  </div>
  <div class="bg-white rounded-2xl p-5 shadow-sm {{ 'ring-2 ring-amber-300' if stats.awaiting.n }}">
    <p class="text-sm text-slate-500">Pagamentos para aprovar</p>
    <p class="text-2xl font-bold">{{ stats.awaiting.n }}</p>
    <p class="text-xs text-slate-400 mt-1">{{ stats.awaiting.total|brl }}</p>
  </div>
  <div class="bg-white rounded-2xl p-5 shadow-sm {{ 'ring-2 ring-red-300' if stats.overdue.n }}">
    <p class="text-sm text-slate-500">Em atraso</p>
    <p class="text-2xl font-bold">{{ stats.overdue.n }}</p>
    <p class="text-xs text-slate-400 mt-1">{{ stats.overdue.total|brl }}</p>
  </div>
  <div class="bg-white rounded-2xl p-5 shadow-sm">
    <p class="text-sm text-slate-500">Vencem em 7 dias</p>
    <p class="text-2xl font-bold">{{ stats.upcoming.n }}</p>
    <p class="text-xs text-slate-400 mt-1">{{ stats.upcoming.total|brl }}</p>
  </div>
  <div class="bg-white rounded-2xl p-5 shadow-sm">
    <p class="text-sm text-slate-500">Recebido neste mês</p>
    <p class="text-2xl font-bold">{{ stats.received.total|brl }}</p>
    <p class="text-xs text-slate-400 mt-1">{{ stats.received.n }} fatura(s) paga(s)</p>
  </div>
  <div class="bg-white rounded-2xl p-5 shadow-sm">
    <p class="text-sm text-slate-500">Total a receber</p>
    <p class="text-2xl font-bold">{{ stats.to_receive.total|brl }}</p>
    <p class="text-xs text-slate-400 mt-1">{{ stats.to_receive.n }} fatura(s) não paga(s)</p>
  </div>
</section>

<form method="post" action="{{ url_for('admin_gerar_faturas') }}" class="mb-10 flex flex-wrap items-center gap-3 text-sm text-slate-500">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <span>Cobrança automática ativa para {{ stats.auto }} cliente(s): as faturas são criadas até 10 dias antes do vencimento.</span>
  <button class="rounded-lg border border-slate-300 hover:bg-white px-3 py-1.5 font-medium text-slate-700">Gerar faturas agora</button>
</form>

<section class="mb-10">
  <h2 class="font-semibold text-lg mb-3">Pagamentos para aprovar ({{ awaiting|length }})</h2>
  {% for inv in awaiting %}
  <div class="bg-white rounded-2xl p-5 shadow-sm mb-3">
    <div class="flex flex-wrap justify-between gap-2">
      <div>
        <p class="font-semibold">{{ inv.client }}</p>
        <p class="text-sm text-slate-500">{{ inv.description }} · venc. {{ inv.due_date|fdate }}</p>
      </div>
      <p class="font-bold">{{ inv.amount_cents|brl }}</p>
    </div>
    <div class="mt-4 flex flex-col lg:flex-row gap-3 lg:items-center">
      {% if inv.proof %}<a href="{{ url_for('proof', name=inv.proof) }}" target="_blank" class="text-sm text-indigo-600 underline">Ver comprovante</a>{% endif %}
      <form method="post" action="{{ url_for('fatura_aprovar', iid=inv.id) }}">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white px-4 py-2 text-sm font-semibold">Aprovar pagamento</button>
      </form>
      <form method="post" action="{{ url_for('fatura_recusar', iid=inv.id) }}" class="flex flex-col sm:flex-row gap-2">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <input name="reason" placeholder="Motivo da recusa" class="rounded-lg border-slate-300 text-sm px-3 py-2">
        <button class="rounded-lg bg-red-600 hover:bg-red-700 text-white px-4 py-2 text-sm font-semibold">Recusar</button>
      </form>
    </div>
  </div>
  {% else %}
  <p class="text-slate-500">Nada para aprovar.</p>
  {% endfor %}
</section>

<section class="mb-10">
  <h2 class="font-semibold text-lg mb-3">Cadastros aguardando aprovação ({{ pending|length }})</h2>
  {% for u in pending %}
  <div class="bg-white rounded-2xl p-5 shadow-sm mb-3 flex flex-wrap justify-between gap-2 items-center">
    <div>
      <p class="font-semibold">{{ u.name }}</p>
      <p class="text-sm text-slate-500">{{ u.email }} · {{ u.phone }}</p>
    </div>
    <a href="{{ url_for('admin_client', uid=u.id) }}" class="rounded-lg bg-indigo-600 text-white px-4 py-2 text-sm font-semibold">Analisar</a>
  </div>
  {% else %}
  <p class="text-slate-500">Nenhum cadastro pendente.</p>
  {% endfor %}
</section>

<section>
  <h2 class="font-semibold text-lg mb-3">Clientes</h2>
  <div class="bg-white rounded-2xl shadow-sm divide-y divide-slate-100">
  {% for c in clients %}
    <a href="{{ url_for('admin_client', uid=c.id) }}" class="flex justify-between items-center px-5 py-4 hover:bg-slate-50">
      <span><span class="font-medium">{{ c.name }}</span> <span class="text-sm text-slate-500">{{ c.email }}</span></span>
      <span class="text-xs px-2.5 py-1 rounded-full bg-slate-100 text-slate-600">{{ USER_STATUS[c.status] }}</span>
    </a>
  {% else %}
    <p class="px-5 py-4 text-slate-500">Nenhum cliente ainda.</p>
  {% endfor %}
  </div>
</section>
{% endblock %}""",

    "admin_client.html": """{% extends "layout.html" %}
{% block title %}{{ cl.name }}{% endblock %}
{% block content %}
<a href="{{ url_for('admin_home') }}" class="text-sm text-indigo-600">← Voltar</a>
<h1 class="text-2xl font-bold mt-2 mb-1">{{ cl.name }}</h1>
<p class="text-sm text-slate-500 mb-8">Situação: {{ USER_STATUS[cl.status] }}</p>

<div class="grid lg:grid-cols-2 gap-6">
  <form method="post" class="bg-white rounded-2xl shadow-sm p-6 space-y-3">
    <h2 class="font-semibold">Dados do cliente</h2>
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <input type="hidden" name="action" value="dados">
    <input name="name" value="{{ cl.name }}" required class="w-full rounded-lg border-slate-300 px-3 py-2.5">
    <input name="email" type="email" value="{{ cl.email }}" required class="w-full rounded-lg border-slate-300 px-3 py-2.5">
    <input name="phone" value="{{ cl.phone or '' }}" placeholder="WhatsApp" class="w-full rounded-lg border-slate-300 px-3 py-2.5">
    <input name="plan" value="{{ cl.plan or '' }}" placeholder="Plano (ex.: Mensal Premium)" class="w-full rounded-lg border-slate-300 px-3 py-2.5">
    <div class="grid grid-cols-2 gap-3">
      <input name="plan_price" value="{{ price_text }}" placeholder="Valor mensal (ex.: 59,90)" class="rounded-lg border-slate-300 px-3 py-2.5">
      <input name="due_day" type="number" min="1" max="28" value="{{ cl.due_day or '' }}" placeholder="Dia do vencimento (1 a 28)" class="rounded-lg border-slate-300 px-3 py-2.5">
    </div>
    <p class="text-xs text-slate-500">Com valor e dia preenchidos, a fatura do mês é criada sozinha 10 dias antes do vencimento. Deixe os dois em branco para não gerar faturas automáticas deste cliente.</p>
    <button class="rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white px-5 py-2.5 font-semibold">Salvar dados</button>
  </form>

  <div class="space-y-6">
    <form method="post" class="bg-white rounded-2xl shadow-sm p-6 space-y-3">
      <h2 class="font-semibold">Redefinir senha</h2>
      <p class="text-sm text-slate-500">A senha atual fica criptografada e não pode ser vista. Você define uma nova.</p>
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <input type="hidden" name="action" value="senha">
      <input name="password" type="password" minlength="8" required placeholder="Nova senha (mínimo 8)" class="w-full rounded-lg border-slate-300 px-3 py-2.5">
      <button class="rounded-lg bg-slate-900 hover:bg-slate-700 text-white px-5 py-2.5 font-semibold">Trocar senha</button>
    </form>

    <form method="post" class="bg-white rounded-2xl shadow-sm p-6 space-y-3">
      <h2 class="font-semibold">Acesso</h2>
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <input type="hidden" name="action" value="status">
      <button class="rounded-lg {{ 'bg-emerald-600 hover:bg-emerald-700' if cl.status != 'active' else 'bg-red-600 hover:bg-red-700' }} text-white px-5 py-2.5 font-semibold">
        {{ 'Aprovar cadastro' if cl.status == 'pending' else ('Reativar acesso' if cl.status == 'blocked' else 'Bloquear acesso') }}
      </button>
    </form>
  </div>
</div>

<section class="mt-8 bg-white rounded-2xl shadow-sm p-6">
  <h2 class="font-semibold mb-4">Nova fatura</h2>
  <form method="post" action="{{ url_for('cliente_fatura_nova', uid=cl.id) }}" class="grid sm:grid-cols-4 gap-3">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <input name="description" required placeholder="Descrição (ex.: Maio/2027)" class="rounded-lg border-slate-300 px-3 py-2.5">
    <input name="amount" required placeholder="Valor (ex.: 59,90)" class="rounded-lg border-slate-300 px-3 py-2.5">
    <input name="due_date" type="date" required class="rounded-lg border-slate-300 px-3 py-2.5">
    <button class="rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white px-5 py-2.5 font-semibold">Criar fatura</button>
  </form>
</section>

<section class="mt-8 bg-white rounded-2xl shadow-sm p-6">
  <h2 class="font-semibold mb-2">Faturas</h2>
  {% for i in items %}{% set inv = i.inv %}
  <div class="border-b border-slate-100 py-4">
    <div class="flex flex-wrap justify-between gap-2">
      <div>
        <p class="font-medium">{{ inv.description }}</p>
        <p class="text-sm text-slate-500">Vencimento {{ inv.due_date|fdate }}</p>
      </div>
      <div class="text-right">
        <p class="font-semibold">{{ inv.amount_cents|brl }}</p>
        <span class="inline-block text-xs font-medium px-2.5 py-1 rounded-full {{ i.cls }}">{{ i.label }}</span>
      </div>
    </div>
    <details class="mt-3">
      <summary class="text-sm text-indigo-600 cursor-pointer">Editar ou excluir</summary>
      <form method="post" action="{{ url_for('fatura_editar', iid=inv.id) }}" class="grid sm:grid-cols-4 gap-3 mt-3">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <input name="description" value="{{ inv.description }}" required class="rounded-lg border-slate-300 px-3 py-2">
        <input name="amount" value="{{ '%.2f'|format(inv.amount_cents / 100)|replace('.', ',') }}" required class="rounded-lg border-slate-300 px-3 py-2">
        <input name="due_date" type="date" value="{{ inv.due_date }}" required class="rounded-lg border-slate-300 px-3 py-2">
        <button class="rounded-lg bg-indigo-600 text-white px-4 py-2 text-sm font-semibold">Salvar</button>
      </form>
      <form method="post" action="{{ url_for('fatura_excluir', iid=inv.id) }}" onsubmit="return confirm('Excluir esta fatura?')" class="mt-2">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="text-sm text-red-600 hover:underline">Excluir fatura</button>
      </form>
    </details>
  </div>
  {% else %}
  <p class="text-slate-500">Nenhuma fatura.</p>
  {% endfor %}
</section>
{% endblock %}""",
}

app.jinja_loader = DictLoader(TEMPLATES)
app.jinja_env.filters["brl"] = brl
app.jinja_env.filters["fdate"] = fmt_date
app.jinja_env.globals["csrf_token"] = csrf_token
app.jinja_env.globals["USER_STATUS"] = USER_STATUS


# ---------- rotas públicas e do cliente ----------

@app.route("/")
def index():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    return redirect(url_for("admin_home" if user["role"] == "admin" else "painel"))


@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():
    if request.method == "POST":
        f = request.form
        if len(f.get("password", "")) < 8:
            flash("A senha precisa ter pelo menos 8 caracteres.")
        else:
            try:
                cur = db().execute(
                    "INSERT INTO users (name, email, phone, password_hash, role, status, created_at) "
                    "VALUES (?, ?, ?, ?, 'client', 'pending', ?)",
                    (f["name"].strip(), f["email"].strip().lower(), f.get("phone", "").strip(),
                     generate_password_hash(f["password"]), now()),
                )
                db().commit()
            except sqlite3.IntegrityError:
                flash("Já existe um cadastro com esse e-mail.")
            else:
                notify_admin(f"🆕 Novo cadastro aguardando aprovação\n{f['name']} · {f.get('phone', '')}\n{f['email']}")
                session["pk_uid"] = cur.lastrowid
                session["pk_until"] = int(time.time()) + 1800
                return redirect(url_for("cadastro_biometria"))
    return render_template("cadastro.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    user = current_user()
    if user is not None and user["status"] == "active":
        return redirect(url_for("admin_home" if user["role"] == "admin" else "painel"))
    if request.method == "POST":
        user = db().execute(
            "SELECT * FROM users WHERE email = ?",
            (request.form.get("email", "").strip().lower(),),
        ).fetchone()
        if user is None or not check_password_hash(user["password_hash"], request.form.get("password", "")):
            flash("E-mail ou senha incorretos.")
        elif user["status"] != "active":
            flash("Seu acesso ainda não foi liberado. Aguarde a aprovação."
                  if user["status"] == "pending" else "Acesso bloqueado. Fale com o suporte.")
        else:
            session.clear()
            session["uid"] = user["id"]
            return redirect(url_for("admin_home" if user["role"] == "admin" else "painel"))
    return render_template("login.html")


@app.route("/admin/login")
def admin_login():
    # endereço antigo: agora o login é único
    return redirect(url_for("login"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# ---------- login com rosto/digital (passkey / WebAuthn) ----------

PK_TTL = 300  # segundos para concluir uma operação


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64u(text):
    if not isinstance(text, str):
        raise ValueError("base64")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _cbor(data, i=0, depth=0):
    """Leitor mínimo de CBOR (só o que o WebAuthn usa). Devolve (valor, próxima posição)."""
    if depth > 8 or i >= len(data):
        raise ValueError("cbor")
    first = data[i]
    i += 1
    major, info = first >> 5, first & 31
    if info < 24:
        val = info
    elif info in (24, 25, 26, 27):
        size = {24: 1, 25: 2, 26: 4, 27: 8}[info]
        if i + size > len(data):
            raise ValueError("cbor")
        val = int.from_bytes(data[i:i + size], "big")
        i += size
    else:
        raise ValueError("cbor")
    if major == 0:
        return val, i
    if major == 1:
        return -1 - val, i
    if major in (2, 3):
        raw = data[i:i + val]
        if len(raw) != val:
            raise ValueError("cbor")
        return (raw if major == 2 else raw.decode()), i + val
    if major == 4:
        items = []
        for _ in range(val):
            item, i = _cbor(data, i, depth + 1)
            items.append(item)
        return items, i
    if major == 5:
        out = {}
        for _ in range(val):
            k, i = _cbor(data, i, depth + 1)
            v, i = _cbor(data, i, depth + 1)
            out[k] = v
        return out, i
    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], i
    raise ValueError("cbor")


def _cose_to_pem(key):
    """Converte a chave pública COSE (ES256 ou RS256) para PEM."""
    kty, alg = key.get(1), key.get(3)
    if kty == 2 and alg == -7 and key.get(-1) == 1:
        x, y = key[-2], key[-3]
        if len(x) != 32 or len(y) != 32:
            raise ValueError("chave")
        pub = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
        ).public_key()
    elif kty == 3 and alg == -257:
        pub = rsa.RSAPublicNumbers(
            int.from_bytes(key[-2], "big"), int.from_bytes(key[-1], "big")
        ).public_key()
    else:
        raise ValueError("algoritmo não suportado")
    pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return pem.decode(), alg


def _verify_signature(pem, alg, data, signature):
    pub = serialization.load_pem_public_key(pem.encode())
    if alg == -7:
        pub.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    elif alg == -257:
        pub.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError("algoritmo")


def _rp():
    """Domínio (rp_id) e origem esperados. PUBLIC_ORIGIN fixa o endereço, se definido."""
    fixed = os.environ.get("PUBLIC_ORIGIN", "").strip().rstrip("/")
    if fixed:
        return urlparse(fixed).hostname, fixed
    scheme = request.headers.get("X-Forwarded-Proto", request.scheme).split(",")[0].strip()
    host = request.host
    return host.split(":")[0], f"{scheme}://{host}"


def _pk_err(message, status=400):
    return jsonify(ok=False, error=message), status


def _pk_new_challenge(kind):
    challenge = secrets.token_bytes(32)
    session["pk_ch"] = _b64u(challenge)
    session["pk_kind"] = kind
    session["pk_exp"] = int(time.time()) + PK_TTL
    return challenge


def _pk_take_challenge(kind):
    ch = session.pop("pk_ch", None)
    k = session.pop("pk_kind", None)
    exp = session.pop("pk_exp", 0)
    if not ch or k != kind or time.time() > exp:
        return None
    return _unb64u(ch)


def _pk_check_client_data(b64, expected_type, challenge, origin):
    raw = _unb64u(b64)
    data = json.loads(raw)
    if data.get("type") != expected_type:
        raise ValueError("tipo")
    if not secrets.compare_digest(_unb64u(data.get("challenge", "")), challenge):
        raise ValueError("desafio")
    if data.get("origin") != origin:
        raise ValueError("origem")
    if data.get("crossOrigin"):
        raise ValueError("cross-origin")
    return raw


def _pk_parse_auth_data(auth_data):
    if len(auth_data) < 37:
        raise ValueError("authData")
    return auth_data[:32], auth_data[32], int.from_bytes(auth_data[33:37], "big"), auth_data[37:]


def _pk_user_for_registration():
    """Usuário logado e ativo, ou quem acabou de se cadastrar (conta pendente, por 30 min)."""
    user = current_user()
    if user is not None and user["status"] == "active":
        return user
    uid = session.get("pk_uid")
    if uid and time.time() < session.get("pk_until", 0):
        return db().execute(
            "SELECT * FROM users WHERE id = ? AND role = 'client' AND status = 'pending'", (uid,)
        ).fetchone()
    return None


def _device_name():
    ua = request.headers.get("User-Agent", "")
    label = "Aparelho"
    for key, name in (("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"),
                      ("Windows", "Windows"), ("Macintosh", "Mac"), ("Linux", "Linux")):
        if key in ua:
            label = name
            break
    return f"{label} · {date.today():%d/%m/%Y}"


@app.route("/cadastro/biometria")
def cadastro_biometria():
    if _pk_user_for_registration() is None:
        return redirect(url_for("login"))
    return render_template("cadastro_bio.html")


@app.route("/seguranca")
@login_required(None)
def seguranca():
    rows = db().execute(
        "SELECT id, name, created_at FROM passkeys WHERE user_id = ? ORDER BY id", (g.user["id"],)
    ).fetchall()
    keys = [{"id": r["id"], "name": r["name"],
             "created": datetime.fromisoformat(r["created_at"]).strftime("%d/%m/%Y")} for r in rows]
    return render_template("seguranca.html", keys=keys)


@app.route("/seguranca/passkey/<int:pid>/remover", methods=["POST"])
@login_required(None)
def pk_remove(pid):
    db().execute("DELETE FROM passkeys WHERE id = ? AND user_id = ?", (pid, g.user["id"]))
    db().commit()
    flash("Acesso por rosto/digital removido.")
    return redirect(url_for("seguranca"))


@app.route("/passkey/registrar/opcoes", methods=["POST"])
def pk_reg_options():
    user = _pk_user_for_registration()
    if user is None:
        return _pk_err("Sessão expirada. Entre na sua conta e tente de novo.", 403)
    rp_id, _ = _rp()
    existing = db().execute(
        "SELECT credential_id FROM passkeys WHERE user_id = ?", (user["id"],)
    ).fetchall()
    options = {
        "rp": {"name": "Portal do Assinante", "id": rp_id},
        "user": {"id": _b64u(str(user["id"]).encode()), "name": user["email"], "displayName": user["name"]},
        "challenge": _b64u(_pk_new_challenge("reg")),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}],
        "timeout": 60000,
        "attestation": "none",
        "authenticatorSelection": {"residentKey": "required", "requireResidentKey": True,
                                   "userVerification": "required"},
        "excludeCredentials": [{"type": "public-key", "id": r["credential_id"]} for r in existing],
    }
    return jsonify(ok=True, options=options)


@app.route("/passkey/registrar/verificar", methods=["POST"])
def pk_reg_verify():
    user = _pk_user_for_registration()
    if user is None:
        return _pk_err("Sessão expirada. Entre na sua conta e tente de novo.", 403)
    challenge = _pk_take_challenge("reg")
    if challenge is None:
        return _pk_err("Tempo esgotado. Tente de novo.")
    rp_id, origin = _rp()
    try:
        cred = json.loads(request.form.get("credential", ""))
        resp = cred["response"]
        _pk_check_client_data(resp["clientDataJSON"], "webauthn.create", challenge, origin)
        att, _ = _cbor(_unb64u(resp["attestationObject"]))
        rp_hash, flags, count, rest = _pk_parse_auth_data(att["authData"])
        if rp_hash != hashlib.sha256(rp_id.encode()).digest():
            raise ValueError("rp")
        if not (flags & 0x01 and flags & 0x04 and flags & 0x40):  # presença, verificação e credencial
            raise ValueError("flags")
        if len(rest) < 18:
            raise ValueError("dados")
        cred_len = int.from_bytes(rest[16:18], "big")
        cred_id = rest[18:18 + cred_len]
        if len(cred_id) != cred_len or not 16 <= cred_len <= 1023:
            raise ValueError("id")
        if _b64u(cred_id) != cred.get("id"):
            raise ValueError("id diferente")
        cose, _ = _cbor(rest, 18 + cred_len)
        pem, alg = _cose_to_pem(cose)
    except Exception as exc:
        app.logger.info("passkey registro recusado: %s", exc)
        return _pk_err("Não foi possível validar este aparelho. Tente de novo.")
    try:
        db().execute(
            "INSERT INTO passkeys (user_id, credential_id, public_key, alg, sign_count, name, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user["id"], _b64u(cred_id), pem, alg, count, _device_name(), now()),
        )
        db().commit()
    except sqlite3.IntegrityError:
        return _pk_err("Este aparelho já está cadastrado.")
    session.pop("pk_uid", None)
    session.pop("pk_until", None)
    return jsonify(ok=True)


@app.route("/passkey/entrar/opcoes", methods=["POST"])
def pk_login_options():
    rp_id, _ = _rp()
    options = {
        "challenge": _b64u(_pk_new_challenge("auth")),
        "rpId": rp_id,
        "timeout": 60000,
        "userVerification": "required",
    }
    return jsonify(ok=True, options=options)


@app.route("/passkey/entrar/verificar", methods=["POST"])
def pk_login_verify():
    challenge = _pk_take_challenge("auth")
    if challenge is None:
        return _pk_err("Tempo esgotado. Tente de novo.")
    rp_id, origin = _rp()
    try:
        cred = json.loads(request.form.get("credential", ""))
        resp = cred["response"]
        row = db().execute("SELECT * FROM passkeys WHERE credential_id = ?", (cred["id"],)).fetchone()
        if row is None:
            raise ValueError("desconhecido")
        client_raw = _pk_check_client_data(resp["clientDataJSON"], "webauthn.get", challenge, origin)
        auth_data = _unb64u(resp["authenticatorData"])
        rp_hash, flags, count, _ = _pk_parse_auth_data(auth_data)
        if rp_hash != hashlib.sha256(rp_id.encode()).digest():
            raise ValueError("rp")
        if not (flags & 0x01 and flags & 0x04):
            raise ValueError("flags")
        handle = resp.get("userHandle")
        if handle and _unb64u(handle) != str(row["user_id"]).encode():
            raise ValueError("usuário")
        _verify_signature(row["public_key"], row["alg"],
                          auth_data + hashlib.sha256(client_raw).digest(), _unb64u(resp["signature"]))
        if (count or row["sign_count"]) and count <= row["sign_count"]:
            raise ValueError("contador")
    except Exception as exc:
        app.logger.info("passkey login recusado: %s", exc)
        return _pk_err("Não foi possível entrar com rosto/digital. Use e-mail e senha.")
    user = db().execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
    if user is None or user["status"] != "active":
        return _pk_err("Seu acesso ainda não foi liberado. Aguarde a aprovação."
                       if user is not None and user["status"] == "pending"
                       else "Acesso bloqueado. Fale com o suporte.")
    db().execute("UPDATE passkeys SET sign_count = ? WHERE id = ?", (count, row["id"]))
    db().commit()
    session.clear()
    session["uid"] = user["id"]
    return jsonify(ok=True, next=url_for("admin_home" if user["role"] == "admin" else "painel"))


@app.route("/painel")
@login_required("client")
def painel():
    rows = db().execute(
        "SELECT * FROM invoices WHERE user_id = ? ORDER BY due_date", (g.user["id"],)
    ).fetchall()
    items = [invoice_item(r) for r in rows]
    open_total = sum(i["inv"]["amount_cents"] for i in items if i["key"] in ("open", "overdue"))
    return render_template("painel.html", user=g.user, items=items, open_total=open_total,
                           nxt=next_charge(g.user, items))


@app.route("/fatura/<int:iid>/ja-paguei", methods=["POST"])
@login_required("client")
def ja_paguei(iid):
    inv = db().execute(
        "SELECT * FROM invoices WHERE id = ? AND user_id = ?", (iid, g.user["id"])
    ).fetchone()
    if inv is None or inv["status"] == "paid" or inv["status"] == "awaiting":
        abort(404)
    try:
        proof = save_proof(request.files.get("comprovante"))
    except ValueError as erro:
        flash(str(erro))
        return redirect(url_for("painel"))
    db().execute(
        "UPDATE invoices SET status = 'awaiting', proof = ?, reject_reason = NULL WHERE id = ?",
        (proof, iid),
    )
    db().commit()
    notify_admin(
        "💰 Pagamento para aprovar\n"
        f"Cliente: {g.user['name']}\n"
        f"Fatura: {inv['description']}\n"
        f"Valor: {brl(inv['amount_cents'])}\n"
        f"Vencimento: {fmt_date(inv['due_date'])}"
    )
    flash("Recebemos! Assim que o pagamento for confirmado, a fatura aparece como paga.")
    return redirect(url_for("painel"))


# ---------- cobrança automática e resumos ----------

ANTECEDENCIA_DIAS = 10  # a fatura é criada até 10 dias antes do vencimento
MESES = ["Janeiro", "Fevereiro", "Março", "Abril", "Maio", "Junho", "Julho",
         "Agosto", "Setembro", "Outubro", "Novembro", "Dezembro"]


def _add_months(first_of_month, n):
    years, month0 = divmod(first_of_month.month - 1 + n, 12)
    return date(first_of_month.year + years, month0 + 1, 1)


def gerar_faturas(conn=None, today=None):
    """Cria as faturas das assinaturas que vencem em até 10 dias. Pode rodar quantas vezes quiser:
    nunca cria duas faturas para o mesmo cliente no mesmo mês. Devolve quantas criou."""
    own = conn is None
    if own:
        conn = sqlite3.connect(DB_PATH, timeout=15)
        conn.row_factory = sqlite3.Row
    today = today or date.today()
    created = 0
    try:
        clients = conn.execute(
            "SELECT * FROM users WHERE role = 'client' AND status = 'active' "
            "AND plan_price_cents > 0 AND due_day BETWEEN 1 AND 28"
        ).fetchall()
        for c in clients:
            start = c["billing_start"] or today.isoformat()
            for n in (0, 1):
                due = _add_months(today.replace(day=1), n).replace(day=c["due_day"])
                if (due - today).days > ANTECEDENCIA_DIAS:
                    continue
                if due < today and due.isoformat() < start:
                    continue  # vencimento anterior à ativação da cobrança automática
                month = due.strftime("%Y-%m")
                if conn.execute(
                    "SELECT 1 FROM invoices WHERE user_id = ? AND substr(due_date, 1, 7) = ?",
                    (c["id"], month),
                ).fetchone():
                    continue
                description = f"{c['plan'] or 'Assinatura'} · {MESES[due.month - 1]}/{due.year}"
                cur = conn.execute(
                    "INSERT OR IGNORE INTO invoices (user_id, description, amount_cents, due_date, period) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (c["id"], description, c["plan_price_cents"], due.isoformat(), month),
                )
                created += cur.rowcount
        conn.commit()
    finally:
        if own:
            conn.close()
    return created


def next_charge(user, items, today=None):
    """Próxima cobrança do cliente: a fatura não paga mais próxima ou, se não houver, a previsão."""
    today = today or date.today()
    unpaid = [i for i in items if i["key"] in ("open", "overdue", "awaiting")]
    if unpaid:
        i = min(unpaid, key=lambda x: x["inv"]["due_date"])
        due = date.fromisoformat(i["inv"]["due_date"])
        return {"due": i["inv"]["due_date"], "amount": i["inv"]["amount_cents"],
                "days": (due - today).days, "key": i["key"], "forecast": False}
    if user["due_day"] and user["plan_price_cents"]:
        months_with_invoice = {i["inv"]["due_date"][:7] for i in items}
        for n in (0, 1, 2):
            due = _add_months(today.replace(day=1), n).replace(day=user["due_day"])
            if due >= today and due.strftime("%Y-%m") not in months_with_invoice:
                return {"due": due.isoformat(), "amount": user["plan_price_cents"],
                        "days": (due - today).days, "key": "forecast", "forecast": True}
    return None


def admin_stats(d):
    today = date.today()
    t = today.isoformat()

    def one(sql, *args):
        row = d.execute(sql, args).fetchone()
        return {"n": row[0], "total": row[1]}

    month = today.strftime("%Y-%m")
    return {
        "active": d.execute("SELECT COUNT(*) FROM users WHERE role = 'client' AND status = 'active'").fetchone()[0],
        "awaiting": one("SELECT COUNT(*), COALESCE(SUM(amount_cents), 0) FROM invoices WHERE status = 'awaiting'"),
        "overdue": one("SELECT COUNT(*), COALESCE(SUM(amount_cents), 0) FROM invoices WHERE status = 'open' AND due_date < ?", t),
        "upcoming": one("SELECT COUNT(*), COALESCE(SUM(amount_cents), 0) FROM invoices WHERE status = 'open' "
                        "AND due_date >= ? AND due_date <= ?", t, (today + timedelta(days=7)).isoformat()),
        "received": one("SELECT COUNT(*), COALESCE(SUM(amount_cents), 0) FROM invoices WHERE status = 'paid' "
                        "AND substr(paid_at, 1, 7) = ?", month),
        "to_receive": one("SELECT COUNT(*), COALESCE(SUM(amount_cents), 0) FROM invoices WHERE status != 'paid'"),
        "auto": d.execute("SELECT COUNT(*) FROM users WHERE role = 'client' AND status = 'active' "
                          "AND plan_price_cents > 0 AND due_day BETWEEN 1 AND 28").fetchone()[0],
    }


@app.route("/admin/gerar-faturas", methods=["POST"])
@login_required("admin")
def admin_gerar_faturas():
    n = gerar_faturas()
    flash(f"{n} fatura(s) gerada(s)." if n else "Nenhuma fatura nova para gerar agora.")
    return redirect(url_for("admin_home"))


@app.cli.command("gerar-faturas")
def cli_gerar_faturas():
    """Gera as faturas que vencem em até 10 dias."""
    click.echo(f"{gerar_faturas()} fatura(s) gerada(s).")


def _agendador():
    """Confere de hora em hora se há faturas para gerar (enquanto o site estiver no ar)."""
    while True:
        try:
            n = gerar_faturas()
            if n:
                notify_admin(f"🧾 {n} fatura(s) gerada(s) automaticamente.")
        except Exception:
            app.logger.exception("Falha ao gerar faturas automáticas")
        time.sleep(3600)


# ---------- administração ----------

@app.route("/admin")
@login_required("admin")
def admin_home():
    d = db()
    awaiting = d.execute(
        "SELECT i.*, u.name AS client FROM invoices i JOIN users u ON u.id = i.user_id "
        "WHERE i.status = 'awaiting' ORDER BY i.due_date"
    ).fetchall()
    pending = d.execute(
        "SELECT * FROM users WHERE role = 'client' AND status = 'pending' ORDER BY created_at"
    ).fetchall()
    clients = d.execute(
        "SELECT * FROM users WHERE role = 'client' ORDER BY name"
    ).fetchall()
    return render_template("admin_home.html", awaiting=awaiting, pending=pending, clients=clients,
                           stats=admin_stats(d))


@app.route("/admin/cliente/<int:uid>", methods=["GET", "POST"])
@login_required("admin")
def admin_client(uid):
    d = db()
    cl = d.execute("SELECT * FROM users WHERE id = ? AND role = 'client'", (uid,)).fetchone()
    if cl is None:
        abort(404)
    if request.method == "POST":
        action = request.form.get("action")
        if action == "dados":
            price_raw = request.form.get("plan_price", "").strip()
            day_raw = request.form.get("due_day", "").strip()
            price_cents = due_day = billing_start = None
            if price_raw or day_raw:
                try:
                    price_cents = parse_amount(price_raw)
                    due_day = int(day_raw)
                    if not 1 <= due_day <= 28:
                        raise ValueError("dia")
                except ValueError:
                    flash("Cobrança automática: informe o valor (ex.: 59,90) e o dia do vencimento (de 1 a 28).")
                    return redirect(url_for("admin_client", uid=uid))
                billing_start = cl["billing_start"] or date.today().isoformat()
            try:
                d.execute(
                    "UPDATE users SET name = ?, email = ?, phone = ?, plan = ?, "
                    "plan_price_cents = ?, due_day = ?, billing_start = ? WHERE id = ?",
                    (request.form["name"].strip(), request.form["email"].strip().lower(),
                     request.form.get("phone", "").strip(), request.form.get("plan", "").strip(),
                     price_cents, due_day, billing_start, uid),
                )
            except sqlite3.IntegrityError:
                flash("Esse e-mail já está em uso por outro cadastro.")
                return redirect(url_for("admin_client", uid=uid))
        elif action == "senha":
            if len(request.form.get("password", "")) < 8:
                flash("A nova senha precisa ter pelo menos 8 caracteres.")
                return redirect(url_for("admin_client", uid=uid))
            d.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                      (generate_password_hash(request.form["password"]), uid))
        elif action == "status":
            novo = "blocked" if cl["status"] == "active" else "active"
            d.execute("UPDATE users SET status = ? WHERE id = ?", (novo, uid))
        d.commit()
        made = gerar_faturas() if action in ("dados", "status") else 0
        flash("Alteração salva." + (f" {made} fatura(s) gerada(s) automaticamente." if made else ""))
        return redirect(url_for("admin_client", uid=uid))

    rows = d.execute("SELECT * FROM invoices WHERE user_id = ? ORDER BY due_date DESC", (uid,)).fetchall()
    price_text = f"{cl['plan_price_cents'] / 100:.2f}".replace(".", ",") if cl["plan_price_cents"] else ""
    return render_template("admin_client.html", cl=cl, items=[invoice_item(r) for r in rows],
                           price_text=price_text)


@app.route("/admin/cliente/<int:uid>/fatura", methods=["POST"])
@login_required("admin")
def cliente_fatura_nova(uid):
    try:
        cents = parse_amount(request.form.get("amount", ""))
    except ValueError:
        flash("Valor inválido. Use o formato 59,90.")
        return redirect(url_for("admin_client", uid=uid))
    db().execute(
        "INSERT INTO invoices (user_id, description, amount_cents, due_date) VALUES (?, ?, ?, ?)",
        (uid, request.form["description"].strip(), cents, request.form["due_date"]),
    )
    db().commit()
    flash("Fatura criada.")
    return redirect(url_for("admin_client", uid=uid))


@app.route("/admin/fatura/<int:iid>/aprovar", methods=["POST"])
@login_required("admin")
def fatura_aprovar(iid):
    get_invoice(iid)
    db().execute("UPDATE invoices SET status = 'paid', paid_at = ? WHERE id = ?", (now(), iid))
    db().commit()
    flash("Pagamento aprovado. Fatura marcada como paga.")
    return redirect(url_for("admin_home"))


@app.route("/admin/fatura/<int:iid>/recusar", methods=["POST"])
@login_required("admin")
def fatura_recusar(iid):
    get_invoice(iid)
    motivo = request.form.get("reason", "").strip() or "pagamento não localizado."
    db().execute(
        "UPDATE invoices SET status = 'open', reject_reason = ? WHERE id = ?", (motivo, iid)
    )
    db().commit()
    flash("Pagamento recusado. A fatura voltou para pendente.")
    return redirect(url_for("admin_home"))


@app.route("/admin/fatura/<int:iid>/editar", methods=["POST"])
@login_required("admin")
def fatura_editar(iid):
    inv = get_invoice(iid)
    try:
        cents = parse_amount(request.form.get("amount", ""))
    except ValueError:
        flash("Valor inválido. Use o formato 59,90.")
        return redirect(url_for("admin_client", uid=inv["user_id"]))
    db().execute(
        "UPDATE invoices SET description = ?, amount_cents = ?, due_date = ? WHERE id = ?",
        (request.form["description"].strip(), cents, request.form["due_date"], iid),
    )
    db().commit()
    flash("Fatura atualizada.")
    return redirect(url_for("admin_client", uid=inv["user_id"]))


@app.route("/admin/fatura/<int:iid>/excluir", methods=["POST"])
@login_required("admin")
def fatura_excluir(iid):
    inv = get_invoice(iid)
    db().execute("DELETE FROM invoices WHERE id = ?", (iid,))
    db().commit()
    flash("Fatura excluída.")
    return redirect(url_for("admin_client", uid=inv["user_id"]))


@app.route("/comprovantes/<path:name>")
@login_required("admin")
def proof(name):
    return send_from_directory(UPLOAD_DIR, name)


@app.cli.command("criar-admin")
@click.option("--email", prompt=True)
@click.option("--nome", prompt=True)
@click.password_option()
def criar_admin(email, nome, password):
    """Cria o único login de administrador (substitui o anterior)."""
    if len(password) < 8:
        raise click.ClickException("A senha precisa ter pelo menos 8 caracteres.")
    d = db()
    d.execute("DELETE FROM users WHERE role = 'admin'")
    d.execute(
        "INSERT INTO users (name, email, phone, password_hash, role, status, created_at) "
        "VALUES (?, ?, '', ?, 'admin', 'active', ?)",
        (nome, email.strip().lower(), generate_password_hash(password), now()),
    )
    d.commit()
    click.echo("Administrador criado.")


if os.environ.get("AGENDADOR", "1") == "1":
    threading.Thread(target=_agendador, daemon=True).start()


if __name__ == "__main__":
    app.run(debug=False)
