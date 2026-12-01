#!/usr/bin/env python3
"""
Servidor de licença do STAKE BOT (login + HWID + heartbeat + painel admin).

Rodar (na VPS):
    ADMIN_PASSWORD='uma-senha-forte' uvicorn servidor:app --host 127.0.0.1 --port 8000
Painel:  https://SEU-DOMINIO/admin

Variáveis de ambiente:
    ADMIN_PASSWORD   senha do painel admin (obrigatória para o painel funcionar)
    LICENCA_DB       caminho do banco SQLite (padrão: licencas.db ao lado deste arquivo)
    LICENCA_HTTPS    "0" só para teste local sem HTTPS (padrão: "1" = cookie só via HTTPS)
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json as _json
import os
import secrets
import sqlite3
import threading
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

DB_PATH = os.environ.get("LICENCA_DB") or str(Path(__file__).resolve().parent / "licencas.db")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
COOKIE_SEGURO = os.environ.get("LICENCA_HTTPS", "1") != "0"

TOKEN_TTL = 15 * 60        # validade do token (renovada a cada heartbeat)
HEARTBEAT_S = 120          # de quanto em quanto tempo o bot deve dar sinal de vida
MAX_FALHAS = 5             # tentativas de senha erradas antes de bloquear
BLOQUEIO_S = 5 * 60        # tempo de bloqueio após MAX_FALHAS
ADMIN_SESSAO_S = 8 * 3600
FUSO_BR = timezone(timedelta(hours=-3))

app = FastAPI(title="Licença STAKE BOT", docs_url=None, redoc_url=None, openapi_url=None)
_lock = threading.Lock()
_falhas: dict[tuple[str, str], list[float]] = {}   # (ip, alvo) -> [n_falhas, bloqueado_ate]
_admin_sessoes: dict[str, tuple[str, float]] = {}  # token -> (csrf, expira_em)


# ───────────────────────── banco ─────────────────────────
def _db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def _init_db() -> None:
    with _db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT NOT NULL UNIQUE COLLATE NOCASE,
            pw_hash     BLOB NOT NULL,
            pw_salt     BLOB NOT NULL,
            hwid        TEXT,
            valid_until TEXT,               -- AAAA-MM-DD (vazio = sem validade)
            banned      INTEGER NOT NULL DEFAULT 0,
            note        TEXT NOT NULL DEFAULT '',
            created_at  TEXT NOT NULL,
            last_login  TEXT,
            last_seen   REAL,
            last_ip     TEXT
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            hwid       TEXT NOT NULL,
            expires_at REAL NOT NULL
        );
        """)
        # Migração: guarda a última tentativa de login vinda de OUTRA máquina
        cols = {r[1] for r in con.execute("PRAGMA table_info(users)")}
        for col in ("hwid_try", "hwid_try_at", "hwid_try_ip"):
            if col not in cols:
                con.execute(f"ALTER TABLE users ADD COLUMN {col} TEXT")


_init_db()


# ───────────────────────── utilidades ─────────────────────────
def _hash_senha(senha: str, salt: bytes) -> bytes:
    return hashlib.scrypt(senha.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _hoje() -> date:
    return datetime.now(FUSO_BR).date()


def _agora_txt() -> str:
    return datetime.now(FUSO_BR).strftime("%Y-%m-%d %H:%M:%S")


def _ip(request: Request) -> str:
    # Atrás do proxy (Caddy/Nginx) o IP real vem em X-Forwarded-For
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "?"


def _bloqueado(chave: tuple[str, str]) -> int:
    """Segundos restantes de bloqueio (0 = liberado)."""
    with _lock:
        reg = _falhas.get(chave)
        if not reg:
            return 0
        resto = int(reg[1] - time.time())
        if reg[1] and resto <= 0:
            _falhas.pop(chave, None)
            return 0
        return max(resto, 0)


def _registrar_falha(chave: tuple[str, str]) -> None:
    with _lock:
        reg = _falhas.setdefault(chave, [0, 0.0])
        reg[0] += 1
        if reg[0] >= MAX_FALHAS:
            reg[1] = time.time() + BLOQUEIO_S
            reg[0] = 0


def _limpar_falhas(chave: tuple[str, str]) -> None:
    with _lock:
        _falhas.pop(chave, None)


def _expirada(valid_until: str | None) -> bool:
    if not valid_until:
        return False
    try:
        return _hoje() > date.fromisoformat(valid_until)
    except ValueError:
        return True


def _erro(status: int, codigo: str, mensagem: str) -> JSONResponse:
    return JSONResponse({"ok": False, "erro": codigo, "mensagem": mensagem}, status_code=status)


# ───────────────────────── API do bot ─────────────────────────
class LoginIn(BaseModel):
    username: str
    password: str
    hwid: str
    version: str = ""


class TokenIn(BaseModel):
    token: str
    hwid: str = ""


@app.post("/api/login")
def api_login(dados: LoginIn, request: Request):
    usuario = dados.username.strip()
    hwid = dados.hwid.strip()
    ip = _ip(request)
    chave = (ip, usuario.lower())
    if not usuario or not dados.password or not (16 <= len(hwid) <= 128):
        return _erro(400, "requisicao_invalida", "Dados de login inválidos.")
    resto = _bloqueado(chave)
    if resto:
        return _erro(429, "muitas_tentativas", f"Muitas tentativas. Tente de novo em {resto // 60 + 1} min.")

    with _db() as con:
        u = con.execute("SELECT * FROM users WHERE username = ?", (usuario,)).fetchone()
        # Calcula o hash mesmo sem usuário, para o tempo de resposta não revelar se ele existe
        salt = u["pw_salt"] if u else b"\x00" * 16
        calc = _hash_senha(dados.password, salt)
        if not u or not hmac.compare_digest(calc, u["pw_hash"]):
            _registrar_falha(chave)
            return _erro(401, "credenciais_invalidas", "Usuário ou senha incorretos.")
        if u["banned"]:
            return _erro(403, "banido", "Esta conta foi bloqueada.")
        if _expirada(u["valid_until"]):
            return _erro(403, "expirada", "Sua licença expirou.")
        if u["hwid"] and not hmac.compare_digest(u["hwid"], hwid):
            con.execute("UPDATE users SET hwid_try = ?, hwid_try_at = ?, hwid_try_ip = ? WHERE id = ?",
                        (hwid, _agora_txt(), ip, u["id"]))
            return _erro(403, "hwid_diferente",
                         "Esta conta está vinculada a outro computador. Peça ao suporte para liberar a troca.")
        _limpar_falhas(chave)

        token = secrets.token_urlsafe(32)
        con.execute("DELETE FROM sessions WHERE user_id = ?", (u["id"],))  # uma sessão por conta
        con.execute("INSERT INTO sessions (token_hash, user_id, hwid, expires_at) VALUES (?, ?, ?, ?)",
                    (_hash_token(token), u["id"], hwid, time.time() + TOKEN_TTL))
        con.execute("UPDATE users SET hwid = COALESCE(hwid, ?), last_login = ?, last_seen = ?, last_ip = ? WHERE id = ?",
                    (hwid, _agora_txt(), time.time(), ip, u["id"]))
    return {"ok": True, "token": token, "expires_in": TOKEN_TTL, "heartbeat_every": HEARTBEAT_S,
            "username": u["username"], "valid_until": u["valid_until"] or None}


@app.post("/api/heartbeat")
def api_heartbeat(dados: TokenIn, request: Request):
    with _db() as con:
        s = con.execute(
            "SELECT s.user_id, s.hwid AS s_hwid, s.expires_at, u.hwid AS u_hwid, u.banned, u.valid_until "
            "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
            (_hash_token(dados.token),)).fetchone()
        if not s or s["expires_at"] < time.time():
            return _erro(401, "sessao_invalida", "Sessão encerrada. Faça login de novo.")
        if s["banned"]:
            return _erro(403, "banido", "Esta conta foi bloqueada.")
        if _expirada(s["valid_until"]):
            return _erro(403, "expirada", "Sua licença expirou.")
        if not s["u_hwid"] or s["u_hwid"] != s["s_hwid"] or (dados.hwid and dados.hwid != s["s_hwid"]):
            return _erro(403, "hwid_diferente", "Computador não autorizado para esta conta.")
        con.execute("UPDATE sessions SET expires_at = ? WHERE token_hash = ?",
                    (time.time() + TOKEN_TTL, _hash_token(dados.token)))
        con.execute("UPDATE users SET last_seen = ?, last_ip = ? WHERE id = ?",
                    (time.time(), _ip(request), s["user_id"]))
    return {"ok": True, "expires_in": TOKEN_TTL, "heartbeat_every": HEARTBEAT_S,
            "valid_until": s["valid_until"] or None}


@app.post("/api/logout")
def api_logout(dados: TokenIn):
    with _db() as con:
        con.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash_token(dados.token),))
    return {"ok": True}


@app.get("/api/ping")
def api_ping():
    return {"ok": True}


# ───────────────────────── painel admin ─────────────────────────
def _resposta_html(corpo: str, nonce: str = "") -> HTMLResponse:
    csp = "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    if nonce:
        csp += f"; script-src 'nonce-{nonce}'"
    else:
        csp += "; script-src 'none'"
    return HTMLResponse(corpo, headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY",
                                        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                                        "Content-Security-Policy": csp})


def _admin_sessao(request: Request) -> str | None:
    """Devolve o CSRF da sessão admin válida, ou None."""
    tok = request.cookies.get("adm", "")
    with _lock:
        reg = _admin_sessoes.get(tok)
        if not reg:
            return None
        if reg[1] < time.time():
            _admin_sessoes.pop(tok, None)
            return None
        return reg[0]


async def _form(request: Request) -> dict[str, str]:
    corpo = (await request.body()).decode("utf-8", "replace")
    return {k: v[0] for k, v in parse_qs(corpo, keep_blank_values=True).items()}


def _situacao(u: sqlite3.Row) -> str:
    if u["banned"]:
        return "bloqueado"
    if _expirada(u["valid_until"]):
        return "expirado"
    return "ativo"


def _executar_acao(f: dict) -> str:
    """Executa uma ação do painel. Devolve a mensagem; levanta ValueError se os dados forem inválidos."""
    acao = str(f.get("acao", ""))

    def _data(v) -> str | None:
        v = str(v or "").strip() or None
        if v:
            date.fromisoformat(v)
        return v

    try:
        with _db() as con:
            if acao == "criar":
                usuario, senha = str(f.get("usuario", "")).strip(), str(f.get("senha", ""))
                if not usuario or len(usuario) > 60 or len(senha) < 4:
                    raise ValueError("Informe um usuário e uma senha com pelo menos 4 caracteres.")
                salt = secrets.token_bytes(16)
                con.execute("INSERT INTO users (username, pw_hash, pw_salt, valid_until, note, created_at) VALUES (?,?,?,?,?,?)",
                            (usuario, _hash_senha(senha, salt), salt, _data(f.get("data")),
                             str(f.get("nota", "")).strip()[:200], _agora_txt()))
                return f"Licença de '{usuario}' criada."
            uid = int(f.get("uid") or 0)
            u = con.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if not u:
                raise ValueError("Conta não encontrada.")
            derruba = False  # True = encerra a sessão ativa (efeito no próximo sinal de vida do bot)
            if acao == "reset_hwid":
                con.execute("UPDATE users SET hwid = NULL, hwid_try = NULL, hwid_try_at = NULL, hwid_try_ip = NULL WHERE id = ?", (uid,))
                msg = "Máquina liberada."; derruba = True
            elif acao == "aceitar_hwid":
                if not u["hwid_try"]:
                    raise ValueError("Não há tentativa de outra máquina para aceitar.")
                con.execute("UPDATE users SET hwid = hwid_try, hwid_try = NULL, hwid_try_at = NULL, hwid_try_ip = NULL WHERE id = ?", (uid,))
                msg = "Máquina trocada. O cliente já pode entrar pelo computador novo."; derruba = True
            elif acao == "definir_hwid":
                novo = str(f.get("hwid", "")).strip()
                if novo and not (16 <= len(novo) <= 128 and novo.isalnum()):
                    raise ValueError("ID de máquina inválido (cole o ID completo mostrado no bot).")
                con.execute("UPDATE users SET hwid = ?, hwid_try = NULL, hwid_try_at = NULL, hwid_try_ip = NULL WHERE id = ?", (novo or None, uid))
                msg = "ID da máquina atualizado." if novo else "Máquina liberada."; derruba = True
            elif acao == "validade":
                con.execute("UPDATE users SET valid_until = ? WHERE id = ?", (_data(f.get("data")), uid)); msg = "Validade atualizada."
            elif acao == "renovar":
                dias = int(f.get("dias") or 0)
                if not 1 <= dias <= 3650:
                    raise ValueError("Quantidade de dias inválida.")
                base = _hoje()
                if u["valid_until"] and not _expirada(u["valid_until"]):
                    base = date.fromisoformat(u["valid_until"])
                nova = (base + timedelta(days=dias)).isoformat()
                con.execute("UPDATE users SET valid_until = ? WHERE id = ?", (nova, uid))
                msg = f"Renovada por {dias} dia(s) — vale até {date.fromisoformat(nova).strftime('%d/%m/%Y')}."
            elif acao == "senha":
                senha = str(f.get("senha", ""))
                if len(senha) < 4:
                    raise ValueError("A senha precisa de pelo menos 4 caracteres.")
                salt = secrets.token_bytes(16)
                con.execute("UPDATE users SET pw_hash = ?, pw_salt = ? WHERE id = ?", (_hash_senha(senha, salt), salt, uid))
                msg = "Senha trocada."; derruba = True
            elif acao == "nota":
                con.execute("UPDATE users SET note = ? WHERE id = ?", (str(f.get("nota", "")).strip()[:200], uid)); msg = "Observação salva."
            elif acao == "banir":
                con.execute("UPDATE users SET banned = 1 WHERE id = ?", (uid,)); msg = "Conta bloqueada."; derruba = True
            elif acao == "desbanir":
                con.execute("UPDATE users SET banned = 0 WHERE id = ?", (uid,)); msg = "Conta desbloqueada."
            elif acao == "excluir":
                con.execute("DELETE FROM users WHERE id = ?", (uid,)); msg = "Conta excluída."; derruba = True
            else:
                raise ValueError("Ação desconhecida.")
            if derruba:
                con.execute("DELETE FROM sessions WHERE user_id = ?", (uid,))
            return msg
    except sqlite3.IntegrityError:
        raise ValueError("Já existe uma conta com esse usuário.")


_ESTILO = """
:root{--bg:#1A2C38;--fundo2:#0F212E;--card:#213743;--borda:#2F4553;--txt:#fff;--txt2:#B1BAD3;--txt3:#7F93A8;
--azul:#1475E1;--azul2:#4C9BFF;--verde:#22c55e;--amarelo:#facc15;--verm:#ff4d5e}
*{box-sizing:border-box}html,body{margin:0}
body{background:var(--bg);color:var(--txt);font:14px/1.45 "Segoe UI",Inter,Helvetica,Arial,sans-serif;min-height:100vh;
background-image:radial-gradient(900px 500px at 0 0,rgba(20,117,225,.16),transparent 60%),radial-gradient(800px 500px at 100% 100%,rgba(85,112,134,.22),transparent 60%)}
button,input,select{font:inherit;color:inherit}
.topo{display:flex;align-items:center;gap:14px;padding:16px 28px;background:rgba(15,33,46,.85);border-bottom:1px solid #24394A;position:sticky;top:0;z-index:5;backdrop-filter:blur(6px)}
.marca{font-size:20px;font-weight:700;letter-spacing:.2px}.marca i{font-style:italic;font-weight:800}
.selo{background:#0D4A94;border:1px solid var(--azul2);border-radius:5px;padding:1px 9px;font-weight:700;font-size:12px}
.topo .sub{color:var(--txt2)}.esp{flex:1}
.wrap{max-width:1320px;margin:0 auto;padding:24px 28px 60px}
.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;margin-bottom:20px}
.stat{background:var(--card);border:1px solid var(--borda);border-radius:12px;padding:16px 18px;cursor:pointer;transition:border-color .15s,transform .15s}
.stat:hover{border-color:var(--azul2);transform:translateY(-1px)}.stat.sel{border-color:var(--azul2);box-shadow:0 0 0 1px var(--azul2) inset}
.stat .n{font-size:30px;font-weight:700;line-height:1.1}.stat .r{color:var(--txt2);margin-top:4px;display:flex;align-items:center;gap:8px}
.pt{width:9px;height:9px;border-radius:50%;display:inline-block;flex:none}
.barra{display:flex;gap:12px;align-items:center;margin-bottom:14px;flex-wrap:wrap}
.busca{flex:1;min-width:240px;background:var(--fundo2);border:1px solid var(--borda);border-radius:9px;padding:11px 14px;outline:none}
.busca:focus,.campo:focus{border-color:var(--azul2)}
.btn{background:#2F4553;border:1px solid #3D5564;border-radius:8px;padding:9px 14px;cursor:pointer;white-space:nowrap;transition:background .15s,border-color .15s}
.btn:hover{border-color:var(--azul2);background:#26425C}.btn.pri{background:linear-gradient(#2A8BF5,#0F5FC2);border-color:#6FB1FF;font-weight:600}
.btn.pri:hover{background:linear-gradient(#4C9BFF,#1470DC)}.btn.per{border-color:#7a2a35;color:#ff8a93}.btn.per:hover{background:#4a1f28;border-color:var(--verm)}
.btn.mini{padding:6px 10px;font-size:13px}.btn:disabled{opacity:.5;cursor:default}
.painel{background:var(--card);border:1px solid var(--borda);border-radius:12px;overflow:hidden}
table{width:100%;border-collapse:collapse}th{color:var(--txt2);font-weight:600;text-align:left;font-size:12.5px;text-transform:uppercase;letter-spacing:.5px;padding:13px 16px;background:rgba(15,33,46,.55);border-bottom:1px solid var(--borda)}
td{padding:13px 16px;border-bottom:1px solid var(--borda);vertical-align:middle}tr:last-child td{border-bottom:0}tbody tr:hover{background:rgba(255,255,255,.025)}
.nome{font-weight:600;font-size:15px}.mudo{color:var(--txt3);font-size:12.5px}.mono{font-family:Consolas,Menlo,monospace;font-size:12.5px}
.tag{display:inline-flex;align-items:center;gap:7px;border-radius:999px;padding:4px 11px;font-size:12.5px;font-weight:600;border:1px solid}
.tag.ativo{color:var(--verde);border-color:#1f7a41;background:rgba(34,197,94,.1)}.tag.expirado{color:var(--amarelo);border-color:#8a7410;background:rgba(250,204,21,.09)}
.tag.bloqueado{color:var(--verm);border-color:#8a2a35;background:rgba(255,77,94,.1)}
.acoes{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}
.vazio{padding:46px;text-align:center;color:var(--txt2)}
.veu{position:fixed;inset:0;background:rgba(5,14,20,.72);display:none;align-items:center;justify-content:center;z-index:20;padding:20px}
.veu.on{display:flex}.modal{background:var(--card);border:1px solid var(--borda);border-radius:14px;width:100%;max-width:460px;padding:24px;box-shadow:0 30px 80px rgba(0,0,0,.5)}
.modal h2{margin:0 0 4px;font-size:19px}.modal p{margin:0 0 16px;color:var(--txt2)}
label{display:block;color:var(--txt2);font-size:12.5px;margin:12px 0 5px}
.campo{width:100%;background:var(--fundo2);border:1px solid var(--borda);border-radius:8px;padding:10px 12px;outline:none}
.linha{display:flex;gap:8px}.linha .campo{flex:1}.rodape{display:flex;gap:10px;justify-content:flex-end;margin-top:20px}
.chips{display:flex;gap:6px;flex-wrap:wrap}.chip{background:var(--fundo2);border:1px solid var(--borda);border-radius:999px;padding:6px 12px;cursor:pointer;font-size:13px}
.chip.sel{background:#12365C;border-color:var(--azul2)}
.caixa{background:var(--fundo2);border:1px dashed #3D5564;border-radius:9px;padding:12px 14px;font-family:Consolas,Menlo,monospace;white-space:pre-wrap;word-break:break-all}
#toasts{position:fixed;right:20px;bottom:20px;display:flex;flex-direction:column;gap:8px;z-index:40}
.toast{background:#12365C;border:1px solid #2F6FB8;border-radius:9px;padding:11px 16px;box-shadow:0 10px 30px rgba(0,0,0,.4);max-width:380px}
.toast.erro{background:#4a1f28;border-color:var(--verm)}
.login{max-width:380px;margin:12vh auto 0;background:var(--card);border:1px solid var(--borda);border-radius:14px;padding:30px}
.login h1{margin:0 0 4px;font-size:22px}.login p{color:var(--txt2);margin:0 0 20px}.aviso{background:#4a1f28;border:1px solid var(--verm);border-radius:8px;padding:9px 12px;margin-bottom:14px}
@media(max-width:1000px){.stats{grid-template-columns:repeat(2,1fr)}th:nth-child(4),td:nth-child(4){display:none}}
"""

_SCRIPT = r"""
const $=(s,r=document)=>r.querySelector(s);
function h(tag,attrs,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(attrs||{})){if(k==='class')e.className=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(v!==false&&v!=null)e.setAttribute(k,v)}
for(const k of kids.flat()){if(k==null||k===false)continue;e.append(k.nodeType?k:document.createTextNode(String(k)))}return e}
let DADOS={stats:{},users:[]},FILTRO='todos',BUSCA='';
function toast(msg,erro){const t=h('div',{class:'toast'+(erro?' erro':'')},msg);$('#toasts').append(t);setTimeout(()=>t.remove(),erro?6000:3500)}
async function api(caminho,corpo){const r=await fetch(caminho,{method:corpo?'POST':'GET',headers:{'Content-Type':'application/json','X-CSRF':CSRF},body:corpo?JSON.stringify(corpo):undefined,credentials:'same-origin'});
if(r.status===401){location.reload();throw new Error('sessão expirada')}const d=await r.json().catch(()=>({}));if(!r.ok||d.ok===false)throw new Error(d.mensagem||'Falha na operação');return d}
async function carregar(silencioso){try{DADOS=await api('/admin/api/users');desenhar()}catch(e){if(!silencioso)toast(e.message,true)}}
async function acao(corpo,fechar){try{const d=await api('/admin/api/acao',corpo);toast(d.mensagem);if(fechar!==false)fecharModal();await carregar();return true}catch(e){toast(e.message,true);return false}}
function dataBR(iso){if(!iso)return'';const[a,m,d]=iso.split('-');return d+'/'+m+'/'+a}
function desenhar(){const s=DADOS.stats;const cards=[['todos','Licenças',s.total,'#B1BAD3'],['ativo','Ativas',s.ativos,'#22c55e'],['online','Online agora',s.online,'#4C9BFF'],['expirado','Expiradas',s.expirados,'#facc15'],['bloqueado','Bloqueadas',s.bloqueados,'#ff4d5e']];
$('#stats').replaceChildren(...cards.map(([k,r,n,c])=>h('div',{class:'stat'+(FILTRO===k?' sel':''),onclick:()=>{FILTRO=k;desenhar()}},h('div',{class:'n'},n??0),h('div',{class:'r'},h('span',{class:'pt',style:'background:'+c}),r))));
const q=BUSCA.trim().toLowerCase();const lista=DADOS.users.filter(u=>{if(FILTRO==='online'&&!u.online)return false;if(['ativo','expirado','bloqueado'].includes(FILTRO)&&u.status!==FILTRO)return false;
return !q||[u.username,u.note,u.hwid||'',u.last_ip||''].join(' ').toLowerCase().includes(q)});
const corpo=$('#linhas');if(!lista.length){corpo.replaceChildren(h('tr',{},h('td',{colspan:6,class:'vazio'},DADOS.users.length?'Nenhuma licença corresponde ao filtro.':'Nenhuma licença ainda. Clique em "Nova licença" para criar a primeira.')));return}
corpo.replaceChildren(...lista.map(u=>{const rot={ativo:'Ativa',expirado:'Expirada',bloqueado:'Bloqueada'}[u.status];
let val=h('div',{},'Sem validade');if(u.valid_until){const d=u.dias_restantes;const cor=d<0?'var(--amarelo)':d<=5?'var(--amarelo)':'var(--txt3)';
val=h('div',{},dataBR(u.valid_until),h('div',{class:'mudo',style:'color:'+cor},d<0?'venceu há '+(-d)+' dia(s)':d===0?'vence hoje':'faltam '+d+' dia(s)'))}
const maq=u.hwid?h('div',{},h('span',{class:'mono'},u.hwid.slice(0,12)+'…'),h('div',{class:'mudo'},'vinculada')):h('div',{class:'mudo'},'livre — vincula no 1º login');
if(u.hwid_try)maq.append(h('div',{style:'margin-top:6px;color:var(--amarelo);font-size:12.5px'},'Outra máquina tentou entrar em '+u.hwid_try_at),h('button',{class:'btn mini',style:'margin-top:5px',onclick:()=>confirmar('Trocar a máquina de '+u.username+'?','Em '+u.hwid_try_at+' alguém com a senha certa tentou entrar de outro computador (ID '+u.hwid_try.slice(0,12)+'…'+(u.hwid_try_ip?', IP '+u.hwid_try_ip:'')+'). Se foi o próprio cliente (trocou de PC ou o ID mudou), aceite. O computador antigo deixa de funcionar.','Trocar para essa máquina',()=>acao({acao:'aceitar_hwid',uid:u.id}))},'Trocar para ela'));
const visto=u.online?h('div',{style:'color:var(--azul2);font-weight:600'},h('span',{class:'pt',style:'background:var(--azul2);margin-right:7px'}),'online'):h('div',{},u.last_seen||'nunca');
return h('tr',{},h('td',{},h('div',{class:'nome'},u.username),u.note?h('div',{class:'mudo'},u.note):null),
h('td',{},h('span',{class:'tag '+u.status},h('span',{class:'pt',style:'background:currentColor'}),rot)),h('td',{},val),h('td',{},maq),
h('td',{},visto,u.last_ip?h('div',{class:'mudo mono'},u.last_ip):null),
h('td',{},h('div',{class:'acoes'},h('button',{class:'btn mini',onclick:()=>modalRenovar(u)},'Renovar'),h('button',{class:'btn mini',onclick:()=>modalEditar(u)},'Editar'),
h('button',{class:'btn mini',disabled:!u.hwid,title:'Liberar para outro computador',onclick:()=>confirmar('Liberar a máquina de '+u.username+'?','A conta poderá ser vinculada a outro computador no próximo login. O computador atual é desconectado.','Liberar máquina',()=>acao({acao:'reset_hwid',uid:u.id}))},'Liberar máquina'),
u.status==='bloqueado'?h('button',{class:'btn mini',onclick:()=>acao({acao:'desbanir',uid:u.id})},'Desbloquear'):h('button',{class:'btn mini per',onclick:()=>confirmar('Bloquear '+u.username+'?','O bot dessa conta para em até 2 minutos e o login passa a ser recusado.','Bloquear',()=>acao({acao:'banir',uid:u.id}),true)},'Bloquear'))))}))}
function abrirModal(...kids){$('#modal').replaceChildren(...kids);$('#veu').classList.add('on');const c=$('#modal input');if(c)c.focus()}
function fecharModal(){$('#veu').classList.remove('on')}
function rodape(...b){return h('div',{class:'rodape'},h('button',{class:'btn',onclick:fecharModal},'Cancelar'),...b)}
function confirmar(titulo,texto,rotulo,fn,perigo){abrirModal(h('h2',{},titulo),h('p',{},texto),rodape(h('button',{class:'btn '+(perigo?'per':'pri'),onclick:fn},rotulo)))}
function senhaAleatoria(){const a='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';const v=new Uint32Array(10);crypto.getRandomValues(v);return[...v].map(x=>a[x%a.length]).join('')}
function somar(dias){const d=new Date();d.setDate(d.getDate()+dias);return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,10)}
function seletorValidade(inicial){let valor=inicial;const data=h('input',{type:'date',class:'campo',value:inicial||''});const chips=h('div',{class:'chips'});
const ops=[['7 dias',7],['30 dias',30],['90 dias',90],['1 ano',365],['Sem validade',0]];
ops.forEach(([r,n])=>chips.append(h('span',{class:'chip',onclick:e=>{[...chips.children].forEach(c=>c.classList.remove('sel'));e.target.classList.add('sel');data.value=n?somar(n):''}},r)));
return{no:h('div',{},chips,h('div',{style:'height:8px'}),data),valor:()=>data.value}}
function modalNova(){const u=h('input',{class:'campo',placeholder:'ex.: joao.silva',maxlength:60}),s=h('input',{class:'campo',value:senhaAleatoria()}),n=h('input',{class:'campo',placeholder:'opcional — nome do cliente, contato...',maxlength:200}),v=seletorValidade(somar(30));
abrirModal(h('h2',{},'Nova licença'),h('p',{},'A conta é vinculada ao computador do cliente no primeiro login.'),h('label',{},'Usuário'),u,h('label',{},'Senha'),
h('div',{class:'linha'},s,h('button',{class:'btn',onclick:()=>{s.value=senhaAleatoria()}},'Gerar')),h('label',{},'Validade'),v.no,h('label',{},'Observação'),n,
rodape(h('button',{class:'btn pri',onclick:async()=>{const usuario=u.value.trim(),senha=s.value;if(await acao({acao:'criar',usuario,senha,data:v.valor(),nota:n.value},false))modalCriada(usuario,senha,v.valor())}},'Criar licença')))}
function modalCriada(usuario,senha,validade){const txt='Usuário: '+usuario+'\nSenha: '+senha+'\nValidade: '+(validade?dataBR(validade):'sem validade');
abrirModal(h('h2',{},'Licença criada'),h('p',{},'Envie estes dados ao cliente. A senha não será mostrada de novo.'),h('div',{class:'caixa'},txt),
h('div',{class:'rodape'},h('button',{class:'btn',onclick:()=>navigator.clipboard.writeText(txt).then(()=>toast('Copiado.'),()=>toast('Não consegui copiar.',true))},'Copiar'),h('button',{class:'btn pri',onclick:fecharModal},'Concluir')))}
function modalRenovar(u){const b=(r,d)=>h('button',{class:'btn',style:'flex:1',onclick:()=>acao({acao:'renovar',uid:u.id,dias:d})},r);
abrirModal(h('h2',{},'Renovar — '+u.username),h('p',{},u.valid_until?(u.dias_restantes<0?'Venceu em '+dataBR(u.valid_until)+'. Os dias contam a partir de hoje.':'Vale até '+dataBR(u.valid_until)+'. Os dias são somados a essa data.'):'Esta licença não tem validade. Renovar define uma data a partir de hoje.'),
h('div',{class:'linha'},b('+7 dias',7),b('+30 dias',30),b('+90 dias',90),b('+1 ano',365)),rodape())}
function modalEditar(u){const v=seletorValidade(u.valid_until),s=h('input',{class:'campo',placeholder:'deixe vazio para não trocar'}),n=h('input',{class:'campo',value:u.note||'',maxlength:200}),hw=h('input',{class:'campo mono',value:u.hwid||'',placeholder:'vazio = livre (vincula no próximo login)',maxlength:128});
abrirModal(h('h2',{},'Editar — '+u.username),h('p',{},'Criada em '+(u.created_at||'—')+(u.last_login?' · último login '+u.last_login:'')),h('label',{},'Validade'),v.no,h('label',{},'Nova senha'),
h('div',{class:'linha'},s,h('button',{class:'btn',onclick:()=>{s.value=senhaAleatoria()}},'Gerar')),h('label',{},'Observação'),n,h('label',{},'ID da máquina (HWID) — cole aqui o ID que o bot do cliente mostra para trocar'),hw,
h('div',{class:'rodape',style:'justify-content:space-between'},h('button',{class:'btn per',onclick:()=>confirmar('Excluir '+u.username+'?','A conta e o histórico dela são apagados. Não dá para desfazer.','Excluir de vez',()=>acao({acao:'excluir',uid:u.id}),true)},'Excluir conta'),
h('div',{style:'display:flex;gap:10px'},h('button',{class:'btn',onclick:fecharModal},'Cancelar'),h('button',{class:'btn pri',onclick:async()=>{try{if((v.valor()||null)!==(u.valid_until||null))await api('/admin/api/acao',{acao:'validade',uid:u.id,data:v.valor()});
if(hw.value.trim()!==(u.hwid||''))await api('/admin/api/acao',{acao:'definir_hwid',uid:u.id,hwid:hw.value.trim()});
if(n.value.trim()!==(u.note||''))await api('/admin/api/acao',{acao:'nota',uid:u.id,nota:n.value});if(s.value){await api('/admin/api/acao',{acao:'senha',uid:u.id,senha:s.value});toast('Nova senha: '+s.value)}
toast('Alterações salvas.');fecharModal();carregar()}catch(e){toast(e.message,true)}}},'Salvar'))))}
$('#busca').addEventListener('input',e=>{BUSCA=e.target.value;desenhar()});$('#nova').addEventListener('click',modalNova);
$('#veu').addEventListener('mousedown',e=>{if(e.target.id==='veu')fecharModal()});document.addEventListener('keydown',e=>{if(e.key==='Escape')fecharModal()});
carregar();setInterval(()=>{if(!$('#veu').classList.contains('on'))carregar(true)},15000);
"""


def _cabecalho(titulo: str) -> str:
    return (f"<!doctype html><html lang='pt-br'><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'><title>{html.escape(titulo)}</title>"
            f"<style>{_ESTILO}</style></head><body>")


_MARCA = "<span class='marca'><i>Stake</i> BOT</span><span class='selo'>PRO</span>"


@app.get("/admin", response_class=HTMLResponse)
def admin_home(request: Request, msg: str = ""):
    if not ADMIN_PASSWORD:
        return _resposta_html(_cabecalho("Painel desativado") + "<div class='login'><h1>Painel desativado</h1>"
                              "<p>Defina a variável de ambiente <b>ADMIN_PASSWORD</b> e reinicie o servidor.</p></div></body></html>")
    csrf = _admin_sessao(request)
    if not csrf:
        aviso = f"<div class='aviso'>{html.escape(msg)}</div>" if msg else ""
        return _resposta_html(
            _cabecalho("Entrar — Licenças") + f"<div class='login'><div style='margin-bottom:18px'>{_MARCA}</div>"
            f"<h1>Painel de licenças</h1><p>Acesso restrito ao administrador.</p>{aviso}"
            f"<form method='post' action='/admin/login'><label>Senha do administrador</label>"
            f"<input class='campo' type='password' name='senha' autofocus required>"
            f"<button class='btn pri' style='width:100%;margin-top:16px;padding:12px'>Entrar</button></form></div></body></html>")
    nonce = secrets.token_urlsafe(16)
    corpo = (
        _cabecalho("Licenças — STAKE BOT")
        + f"<div class='topo'>{_MARCA}<span class='sub'>Painel de licenças</span><span class='esp'></span>"
          f"<form method='post' action='/admin/sair' style='margin:0'><input type='hidden' name='csrf' value='{html.escape(csrf)}'>"
          f"<button class='btn'>Sair</button></form></div>"
          f"<div class='wrap'><div class='stats' id='stats'></div>"
          f"<div class='barra'><input class='busca' id='busca' placeholder='Buscar por usuário, observação, máquina ou IP...'>"
          f"<button class='btn pri' id='nova'>+ Nova licença</button></div>"
          f"<div class='painel'><table><thead><tr><th>Usuário</th><th>Situação</th><th>Validade</th><th>Máquina</th>"
          f"<th>Último acesso</th><th style='text-align:right'>Ações</th></tr></thead><tbody id='linhas'>"
          f"<tr><td colspan='6' class='vazio'>Carregando...</td></tr></tbody></table></div></div>"
          f"<div class='veu' id='veu'><div class='modal' id='modal'></div></div><div id='toasts'></div>"
          f"<script nonce='{nonce}'>const CSRF={_json.dumps(csrf)};{_SCRIPT}</script></body></html>")
    return _resposta_html(corpo, nonce)


@app.get("/admin/api/users")
def admin_api_users(request: Request):
    csrf = _admin_sessao(request)
    if not csrf or not hmac.compare_digest(request.headers.get("x-csrf", ""), csrf):
        return _erro(401, "nao_autorizado", "Sessão expirada.")
    with _db() as con:
        rows = con.execute("SELECT * FROM users ORDER BY username COLLATE NOCASE").fetchall()
    agora, hoje = time.time(), _hoje()
    users, st = [], {"total": 0, "ativos": 0, "online": 0, "expirados": 0, "bloqueados": 0}
    for u in rows:
        sit = _situacao(u)
        online = bool(sit == "ativo" and u["last_seen"] and agora - u["last_seen"] < HEARTBEAT_S * 2 + 30)
        dias = None
        if u["valid_until"]:
            try:
                dias = (date.fromisoformat(u["valid_until"]) - hoje).days
            except ValueError:
                dias = -1
        st["total"] += 1
        st[{"ativo": "ativos", "expirado": "expirados", "bloqueado": "bloqueados"}[sit]] += 1
        st["online"] += 1 if online else 0
        users.append({
            "id": u["id"], "username": u["username"], "note": u["note"], "status": sit,
            "valid_until": u["valid_until"] or None, "dias_restantes": dias, "hwid": u["hwid"], "online": online,
            "hwid_try": u["hwid_try"], "hwid_try_ip": u["hwid_try_ip"],
            "hwid_try_at": (datetime.strptime(u["hwid_try_at"], "%Y-%m-%d %H:%M:%S").strftime("%d/%m %H:%M") if u["hwid_try_at"] else None),
            "last_seen": datetime.fromtimestamp(u["last_seen"], FUSO_BR).strftime("%d/%m/%Y %H:%M") if u["last_seen"] else None,
            "last_ip": u["last_ip"], "created_at": (u["created_at"] or "")[:16], "last_login": (u["last_login"] or "")[:16] or None,
        })
    return {"ok": True, "stats": st, "users": users}


@app.post("/admin/api/acao")
async def admin_api_acao(request: Request):
    csrf = _admin_sessao(request)
    if not csrf or not hmac.compare_digest(request.headers.get("x-csrf", ""), csrf):
        return _erro(401, "nao_autorizado", "Sessão expirada.")
    try:
        dados = _json.loads((await request.body()) or b"{}")
        if not isinstance(dados, dict):
            raise ValueError("Requisição inválida.")
        return {"ok": True, "mensagem": _executar_acao(dados)}
    except (ValueError, TypeError) as e:
        return _erro(400, "dados_invalidos", str(e) or "Dados inválidos.")


@app.post("/admin/login")
async def admin_login(request: Request):
    chave = (_ip(request), "__admin__")
    if _bloqueado(chave):
        return RedirectResponse("/admin?msg=Muitas+tentativas.+Aguarde+alguns+minutos.", status_code=303)
    senha = (await _form(request)).get("senha", "")
    if not ADMIN_PASSWORD or not hmac.compare_digest(senha.encode(), ADMIN_PASSWORD.encode()):
        _registrar_falha(chave)
        return RedirectResponse("/admin?msg=Senha+incorreta.", status_code=303)
    _limpar_falhas(chave)
    tok, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    with _lock:
        _admin_sessoes[tok] = (csrf, time.time() + ADMIN_SESSAO_S)
    resp = RedirectResponse("/admin", status_code=303)
    resp.set_cookie("adm", tok, max_age=ADMIN_SESSAO_S, httponly=True, samesite="strict", secure=COOKIE_SEGURO)
    return resp


@app.post("/admin/sair")
async def admin_sair(request: Request):
    csrf = _admin_sessao(request)
    if csrf and hmac.compare_digest((await _form(request)).get("csrf", ""), csrf):
        with _lock:
            _admin_sessoes.pop(request.cookies.get("adm", ""), None)
    resp = RedirectResponse("/admin", status_code=303)
    resp.delete_cookie("adm")
    return resp
