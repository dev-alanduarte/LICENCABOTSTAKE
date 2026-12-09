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
    ATUALIZACAO_URL  endereço do site de download, ex.: https://update.seudominio.com
                     (vazio = a página de download abre no mesmo endereço da licença)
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

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

DB_PATH = os.environ.get("LICENCA_DB") or str(Path(__file__).resolve().parent / "licencas.db")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
ADMIN_USER = (os.environ.get("ADMIN_USER", "") or "admin").strip()  # usuário do GESTOR (só cuida de admins)
OPERACAO_USER = (os.environ.get("OPERACAO_USER", "") or "operacao").strip()  # admin comum que recebe as licenças antigas
COOKIE_SEGURO = os.environ.get("LICENCA_HTTPS", "1") != "0"

TOKEN_TTL = 15 * 60        # validade do token (renovada a cada heartbeat)
HEARTBEAT_S = 120          # de quanto em quanto tempo o bot deve dar sinal de vida
MAX_FALHAS = 5             # tentativas de senha erradas antes de bloquear
BLOQUEIO_S = 5 * 60        # tempo de bloqueio após MAX_FALHAS
ADMIN_SESSAO_S = 8 * 3600
ATUALIZACAO_URL = (os.environ.get("ATUALIZACAO_URL", "") or "").strip().rstrip("/")
TICKET_TTL = 30 * 60       # validade do link de download que o bot abre no navegador
RELEASES_DIR = Path(os.environ.get("LICENCA_RELEASES") or (Path(__file__).resolve().parent / "releases"))
RELEASES_DIR.mkdir(parents=True, exist_ok=True)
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
        CREATE TABLE IF NOT EXISTS releases (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            version    TEXT NOT NULL,
            filename   TEXT NOT NULL,      -- nome no disco (em releases/)
            orig_name  TEXT NOT NULL,      -- nome original para o download
            sha256     TEXT NOT NULL,
            size       INTEGER NOT NULL,
            mandatory  INTEGER NOT NULL DEFAULT 0,
            notes      TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS download_tickets (
            ticket_hash TEXT PRIMARY KEY,
            user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at  REAL NOT NULL
        );
        """)
        con.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            username   TEXT NOT NULL UNIQUE COLLATE NOCASE,
            pw_hash    BLOB NOT NULL,
            pw_salt    BLOB NOT NULL,
            is_master  INTEGER NOT NULL DEFAULT 0,
            pode_versao INTEGER NOT NULL DEFAULT 0,
            note       TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            last_login TEXT
        );""")
        # Migração: guarda a última tentativa de login vinda de OUTRA máquina
        cols = {r[1] for r in con.execute("PRAGMA table_info(users)")}
        for col in ("hwid_try", "hwid_try_at", "hwid_try_ip"):
            if col not in cols:
                con.execute(f"ALTER TABLE users ADD COLUMN {col} TEXT")
        # Migração: dono de cada licença (qual admin a gerencia)
        if "owner_id" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN owner_id INTEGER")
        # Migração: permissão do admin comum publicar versão do app
        cols_a = {r[1] for r in con.execute("PRAGMA table_info(admins)")}
        if "pode_versao" not in cols_a:
            con.execute("ALTER TABLE admins ADD COLUMN pode_versao INTEGER NOT NULL DEFAULT 0")


def _bootstrap_master() -> None:
    """Garante o GESTOR (admin-mestre), com usuário/senha vindos das variáveis de ambiente
    (ADMIN_USER / ADMIN_PASSWORD). O gestor NÃO possui licenças: as licenças antigas (sem
    dono, ou que tenham ficado no gestor) vão para um admin comum 'operacao'."""
    if not ADMIN_PASSWORD:
        return
    with _db() as con:
        salt = secrets.token_bytes(16)
        ph = _hash_senha(ADMIN_PASSWORD, salt)
        mestre = con.execute("SELECT * FROM admins WHERE is_master = 1").fetchone()
        if mestre:
            # mantém o env como fonte da verdade do gestor (usuário e senha)
            con.execute("UPDATE admins SET username = ?, pw_hash = ?, pw_salt = ? WHERE id = ?",
                        (ADMIN_USER, ph, salt, mestre["id"]))
            mid = mestre["id"]
        else:
            con.execute("INSERT INTO admins (username, pw_hash, pw_salt, is_master, note, created_at) "
                        "VALUES (?,?,?,1,?,?)", (ADMIN_USER, ph, salt, "Gestor de admins", _agora_txt()))
            mid = con.execute("SELECT id FROM admins WHERE is_master = 1").fetchone()["id"]
        # O gestor não administra licenças: mover as órfãs (e as que por engano
        # ficaram no gestor) para um admin comum 'operacao'.
        precisa = con.execute("SELECT COUNT(*) n FROM users WHERE owner_id IS NULL OR owner_id = ?",
                              (mid,)).fetchone()["n"]
        if precisa:
            op = con.execute("SELECT id FROM admins WHERE username = ?", (OPERACAO_USER,)).fetchone()
            if op:
                opid = op["id"]
            else:
                s2 = secrets.token_bytes(16)
                con.execute("INSERT INTO admins (username, pw_hash, pw_salt, is_master, pode_versao, note, created_at) "
                            "VALUES (?,?,?,0,1,?,?)",
                            (OPERACAO_USER, _hash_senha(secrets.token_urlsafe(9), s2), s2,
                             "Licenças migradas — defina a senha pelo gestor (Editar)", _agora_txt()))
                opid = con.execute("SELECT id FROM admins WHERE username = ?", (OPERACAO_USER,)).fetchone()["id"]
            con.execute("UPDATE users SET owner_id = ? WHERE owner_id IS NULL OR owner_id = ?", (opid, mid))


_init_db()


# ───────────────────────── utilidades ─────────────────────────
def _hash_senha(senha: str, salt: bytes) -> bytes:
    return hashlib.scrypt(senha.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _versao_tupla(v: str) -> tuple:
    try:
        return tuple(int(x) for x in str(v).strip().split("."))
    except Exception:
        return (0,)


def _versao_valida(v: str) -> bool:
    import re
    return bool(re.fullmatch(r"\d+(\.\d+){0,3}", str(v or "").strip()))


def _release_atual():
    with _db() as con:
        return con.execute("SELECT * FROM releases ORDER BY id DESC LIMIT 1").fetchone()


def _update_para(versao_cliente: str) -> dict | None:
    """Info de atualização se houver release mais novo que a versão do cliente."""
    r = _release_atual()
    if not r:
        return None
    if _versao_tupla(r["version"]) <= _versao_tupla(versao_cliente or "0"):
        return None
    # Toda atualização é obrigatória: quem está na versão antiga não usa o bot até baixar a nova.
    return {"version": r["version"], "mandatory": True, "notes": r["notes"],
            "size": r["size"], "sha256": r["sha256"], "url": "/api/download"}


def _hoje() -> date:
    return datetime.now(FUSO_BR).date()


def _agora_txt() -> str:
    return datetime.now(FUSO_BR).strftime("%Y-%m-%d %H:%M:%S")


_bootstrap_master()  # depende de _hash_senha e _agora_txt (definidos acima)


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
            "username": u["username"], "valid_until": u["valid_until"] or None,
            "update": _update_para(dados.version)}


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


@app.get("/api/version")
def api_version(current: str = ""):
    r = _release_atual()
    if not r:
        return {"ok": True, "version": None}
    return {"ok": True, "version": r["version"], "mandatory": True,
            "notes": r["notes"], "size": r["size"], "sha256": r["sha256"], "url": "/api/download",
            "update": _update_para(current)}


def _usuario_da_sessao(token: str) -> int | None:
    """Id do usuário dono de uma sessão válida do bot (ou None)."""
    with _db() as con:
        s = con.execute("SELECT s.user_id, u.banned, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id "
                        "WHERE s.token_hash = ?", (_hash_token(token),)).fetchone()
    if not s or s["expires_at"] < time.time() or s["banned"]:
        return None
    return s["user_id"]


def _ticket_valido(ticket: str) -> bool:
    if not ticket or len(ticket) > 100:
        return False
    with _db() as con:
        k = con.execute("SELECT k.expires_at, u.banned FROM download_tickets k JOIN users u ON u.id = k.user_id "
                        "WHERE k.ticket_hash = ?", (_hash_token(ticket),)).fetchone()
    return bool(k and k["expires_at"] >= time.time() and not k["banned"])


@app.post("/api/atualizacao")
def api_atualizacao(dados: TokenIn):
    """O bot pede o link da página de download; o cliente baixa a versão nova pelo navegador.
    O link vale por TICKET_TTL e não carrega o token da sessão."""
    uid = _usuario_da_sessao(dados.token)
    if uid is None:
        return _erro(401, "sessao_invalida", "Faça login para baixar a atualização.")
    r = _release_atual()
    if not r:
        return _erro(404, "sem_release", "Nenhuma versão publicada.")
    ticket = secrets.token_urlsafe(24)
    with _db() as con:
        con.execute("DELETE FROM download_tickets WHERE expires_at < ?", (time.time(),))
        con.execute("INSERT INTO download_tickets (ticket_hash, user_id, expires_at) VALUES (?, ?, ?)",
                    (_hash_token(ticket), uid, time.time() + TICKET_TTL))
    return {"ok": True, "url": f"{ATUALIZACAO_URL}/atualizacao?t={ticket}", "expires_in": TICKET_TTL, "version": r["version"]}


# Usado pelos bots antigos (até a 2.1.2), que baixam e se substituem sozinhos.
# Os novos abrem a página /atualizacao no navegador. Manter enquanto houver bot antigo em uso.
@app.post("/api/download")
def api_download(dados: TokenIn):
    if _usuario_da_sessao(dados.token) is None:
        return _erro(401, "sessao_invalida", "Faça login para baixar a atualização.")
    r = _release_atual()
    if not r:
        return _erro(404, "sem_release", "Nenhuma versão publicada.")
    caminho = RELEASES_DIR / r["filename"]
    if not caminho.is_file():
        return _erro(404, "arquivo_sumiu", "O arquivo da versão não está no servidor.")
    return FileResponse(str(caminho), filename=r["orig_name"], media_type="application/octet-stream")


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


def _admin_ctx(request: Request) -> dict | None:
    """Devolve a sessão admin válida {csrf, aid, master, user}, ou None."""
    tok = request.cookies.get("adm", "")
    with _lock:
        reg = _admin_sessoes.get(tok)
        if not reg:
            return None
        if reg["exp"] < time.time():
            _admin_sessoes.pop(tok, None)
            return None
        return reg


def _admin_sessao(request: Request) -> str | None:
    """Compatível com o código antigo: devolve só o CSRF da sessão válida, ou None."""
    ctx = _admin_ctx(request)
    return ctx["csrf"] if ctx else None


def _admin_por_login(usuario: str, senha: str):
    """Confere usuário+senha na tabela de admins. Devolve a linha do admin ou None."""
    if not ADMIN_PASSWORD:
        return None
    with _db() as con:
        a = con.execute("SELECT * FROM admins WHERE username = ?", (usuario,)).fetchone()
    if not a:
        return None
    if not hmac.compare_digest(_hash_senha(senha, a["pw_salt"]), a["pw_hash"]):
        return None
    return a


def _checa_admin(request: Request, exige_master: bool = False, exige_versao: bool = False):
    """Valida sessão + CSRF (cabeçalho X-CSRF). Devolve (ctx, None) se ok,
    ou (None, resposta_de_erro) para o endpoint devolver direto."""
    ctx = _admin_ctx(request)
    if not ctx or not hmac.compare_digest(request.headers.get("x-csrf", ""), ctx["csrf"]):
        return None, _erro(401, "nao_autorizado", "Sessão expirada.")
    if exige_master and not ctx["master"]:
        return None, _erro(403, "sem_permissao", "Só o admin mestre pode fazer isso.")
    if exige_versao and not ctx["versao"]:
        return None, _erro(403, "sem_permissao", "Você não tem permissão para publicar versão.")
    return ctx, None


async def _form(request: Request) -> dict[str, str]:
    corpo = (await request.body()).decode("utf-8", "replace")
    return {k: v[0] for k, v in parse_qs(corpo, keep_blank_values=True).items()}


def _situacao(u: sqlite3.Row) -> str:
    if u["banned"]:
        return "bloqueado"
    if _expirada(u["valid_until"]):
        return "expirado"
    return "ativo"


def _executar_acao(f: dict, ctx: dict) -> str:
    """Executa uma ação do painel. Devolve a mensagem; levanta ValueError se os dados forem inválidos.
    ctx = sessão do admin (para marcar/conferir o dono da licença)."""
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
                con.execute("INSERT INTO users (username, pw_hash, pw_salt, valid_until, note, created_at, owner_id) VALUES (?,?,?,?,?,?,?)",
                            (usuario, _hash_senha(senha, salt), salt, _data(f.get("data")),
                             str(f.get("nota", "")).strip()[:200], _agora_txt(), ctx["aid"]))
                return f"Licença de '{usuario}' criada."
            uid = int(f.get("uid") or 0)
            u = con.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if not u:
                raise ValueError("Conta não encontrada.")
            if not ctx["master"] and u["owner_id"] != ctx["aid"]:
                raise ValueError("Essa licença é de outro admin.")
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
            elif acao == "dono":
                if not ctx["master"]:
                    raise ValueError("Só o admin mestre pode transferir uma licença.")
                novo = int(f.get("owner") or 0)
                dest = con.execute("SELECT username FROM admins WHERE id = ?", (novo,)).fetchone()
                if not dest:
                    raise ValueError("Admin de destino não existe.")
                con.execute("UPDATE users SET owner_id = ? WHERE id = ?", (novo, uid))
                msg = f"Licença transferida para '{dest['username']}'."
            else:
                raise ValueError("Ação desconhecida.")
            if derruba:
                con.execute("DELETE FROM sessions WHERE user_id = ?", (uid,))
            return msg
    except sqlite3.IntegrityError:
        raise ValueError("Já existe uma conta com esse usuário.")


def _derruba_admin(aid: int) -> None:
    """Encerra as sessões ativas de um admin (ao trocar a senha dele ou excluí-lo)."""
    with _lock:
        for tok in [t for t, r in _admin_sessoes.items() if r.get("aid") == aid]:
            _admin_sessoes.pop(tok, None)


def _executar_admin(f: dict, ctx: dict) -> str:
    """Cria/edita/remove um admin (só o mestre chama). Devolve a mensagem."""
    acao = str(f.get("acao", ""))
    try:
        with _db() as con:
            if acao == "criar":
                usuario, senha = str(f.get("usuario", "")).strip(), str(f.get("senha", ""))
                if not usuario or len(usuario) > 60 or len(senha) < 4:
                    raise ValueError("Informe um usuário e uma senha com pelo menos 4 caracteres.")
                salt = secrets.token_bytes(16)
                con.execute("INSERT INTO admins (username, pw_hash, pw_salt, is_master, note, created_at) "
                            "VALUES (?,?,?,0,?,?)",
                            (usuario, _hash_senha(senha, salt), salt, str(f.get("nota", "")).strip()[:200], _agora_txt()))
                return f"Admin '{usuario}' criado."
            aid = int(f.get("aid") or 0)
            a = con.execute("SELECT * FROM admins WHERE id = ?", (aid,)).fetchone()
            if not a:
                raise ValueError("Admin não encontrado.")
            if a["is_master"]:
                raise ValueError("O admin mestre é controlado pelas variáveis do servidor "
                                 "(ADMIN_USER / ADMIN_PASSWORD), não pelo painel.")
            if acao == "senha":
                senha = str(f.get("senha", ""))
                if len(senha) < 4:
                    raise ValueError("A senha precisa de pelo menos 4 caracteres.")
                salt = secrets.token_bytes(16)
                con.execute("UPDATE admins SET pw_hash = ?, pw_salt = ? WHERE id = ?", (_hash_senha(senha, salt), salt, aid))
                _derruba_admin(aid)
                return "Senha do admin trocada."
            if acao == "nota":
                con.execute("UPDATE admins SET note = ? WHERE id = ?", (str(f.get("nota", "")).strip()[:200], aid))
                return "Observação salva."
            if acao == "versao":
                pode = 1 if f.get("valor") else 0
                con.execute("UPDATE admins SET pode_versao = ? WHERE id = ?", (pode, aid))
                _derruba_admin(aid)  # força re-login para a permissão valer na hora
                return "Pode publicar versão: " + ("sim." if pode else "não.")
            if acao == "excluir":
                movidas = con.execute("SELECT COUNT(*) n FROM users WHERE owner_id = ?", (aid,)).fetchone()["n"]
                con.execute("UPDATE users SET owner_id = ? WHERE owner_id = ?", (ctx["aid"], aid))
                con.execute("DELETE FROM admins WHERE id = ?", (aid,))
                _derruba_admin(aid)
                return "Admin excluído." + (f" {movidas} licença(s) passaram para você." if movidas else "")
            raise ValueError("Ação desconhecida.")
    except sqlite3.IntegrityError:
        raise ValueError("Já existe um admin com esse usuário.")


_ESTILO = """
:root{--bg:#152731;--bg2:#0E1E28;--card:#1E3442;--card2:#223a4a;--borda:#2C4454;--borda2:#365064;
--txt:#EAF1F8;--txt2:#9FB2C6;--txt3:#6B829A;--azul:#1475E1;--azul2:#4C9BFF;--azulc:#2A8BF5;
--verde:#2BD17E;--amarelo:#FFC53D;--verm:#FF5B6B}
*{box-sizing:border-box;-webkit-font-smoothing:antialiased}html,body{margin:0}
body{background:var(--bg);color:var(--txt);min-height:100vh;
font:14px/1.5 "Segoe UI Variable","Segoe UI",Inter,system-ui,Helvetica,Arial,sans-serif;
background-image:radial-gradient(1100px 620px at -5% -10%,rgba(20,117,225,.20),transparent 55%),
radial-gradient(900px 560px at 105% 8%,rgba(43,209,126,.07),transparent 55%),
radial-gradient(1000px 700px at 50% 120%,rgba(76,155,255,.10),transparent 60%)}
button,input,select{font:inherit;color:inherit}::selection{background:rgba(20,117,225,.4)}
::-webkit-scrollbar{width:11px;height:11px}::-webkit-scrollbar-thumb{background:#33506333;border:3px solid transparent;border-radius:9px;background-clip:padding-box}
::-webkit-scrollbar-thumb:hover{background:#4C9BFF55;background-clip:padding-box}
.topo{display:flex;align-items:center;gap:16px;padding:15px 30px;position:sticky;top:0;z-index:8;
background:linear-gradient(180deg,rgba(14,30,40,.96),rgba(14,30,40,.82));border-bottom:1px solid #22384733;backdrop-filter:blur(10px)}
.topo::before{content:"";position:absolute;left:0;top:0;right:0;height:2px;background:linear-gradient(90deg,var(--azul),transparent 60%)}
.logo{height:30px;display:block;filter:drop-shadow(0 2px 6px rgba(0,0,0,.35))}
.selo{background:linear-gradient(180deg,#1A5FB4,#0D4A94);border:1px solid var(--azul2);border-radius:6px;padding:3px 10px;font-weight:700;font-size:11.5px;letter-spacing:.6px;box-shadow:0 2px 8px rgba(20,117,225,.3)}
.topo .sub{color:var(--txt2);font-size:14px;border-left:1px solid var(--borda);padding-left:16px}.esp{flex:1}
.wrap{max-width:1340px;margin:0 auto;padding:26px 30px 70px}
.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;margin-bottom:22px}
.stat{position:relative;background:linear-gradient(180deg,var(--card),var(--bg2));border:1px solid var(--borda);border-radius:14px;padding:17px 18px 16px;cursor:pointer;overflow:hidden;transition:.18s}
.stat::after{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--cor,transparent);opacity:.9}
.stat:hover{transform:translateY(-2px);border-color:var(--borda2);box-shadow:0 10px 26px rgba(0,0,0,.28)}
.stat.sel{border-color:var(--azul2);box-shadow:0 0 0 1px var(--azul2) inset,0 8px 24px rgba(20,117,225,.18)}
.stat .n{font-size:32px;font-weight:800;line-height:1;letter-spacing:-.5px}
.stat .r{color:var(--txt2);margin-top:7px;display:flex;align-items:center;gap:8px;font-size:13px}
.pt{width:8px;height:8px;border-radius:50%;display:inline-block;flex:none;box-shadow:0 0 6px currentColor}
.barra{display:flex;gap:12px;align-items:center;margin-bottom:16px;flex-wrap:wrap}
.busca{flex:1;min-width:240px;background:var(--bg2);border:1px solid var(--borda);border-radius:11px;padding:12px 15px 12px 42px;outline:none;transition:.15s;
background-image:url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='18' height='18' fill='none' stroke='%239FB2C6' stroke-width='2' stroke-linecap='round'><circle cx='8' cy='8' r='6'/><path d='M13 13l4 4'/></svg>");background-repeat:no-repeat;background-position:14px center}
.busca::placeholder{color:var(--txt3)}.busca:focus,.campo:focus{border-color:var(--azul2);box-shadow:0 0 0 3px rgba(76,155,255,.14)}
.btn{background:var(--card2);border:1px solid var(--borda2);border-radius:9px;padding:10px 15px;cursor:pointer;white-space:nowrap;font-weight:500;transition:.15s;color:var(--txt)}
.btn:hover{border-color:var(--azul2);background:#294963}.btn:active{transform:translateY(1px)}
.btn.pri{background:linear-gradient(180deg,var(--azulc),#0F5FC2);border-color:#6FB1FF;font-weight:600;box-shadow:0 4px 14px rgba(20,117,225,.3)}
.btn.pri:hover{background:linear-gradient(180deg,#4FA0FF,#1470DC)}
.btn.per{border-color:#6e2832;color:#ff9aa3;background:#2a1920}.btn.per:hover{background:#4a1f28;border-color:var(--verm)}
.btn.mini{padding:6px 11px;font-size:12.5px;border-radius:8px}.btn:disabled{opacity:.45;cursor:default;transform:none}
.painel{background:linear-gradient(180deg,var(--card),var(--bg2));border:1px solid var(--borda);border-radius:16px;overflow:hidden;box-shadow:0 14px 40px rgba(0,0,0,.26)}
table{width:100%;border-collapse:collapse}
th{color:var(--txt3);font-weight:600;text-align:left;font-size:11.5px;text-transform:uppercase;letter-spacing:.7px;padding:14px 18px;background:rgba(10,22,30,.5);border-bottom:1px solid var(--borda)}
td{padding:14px 18px;border-bottom:1px solid #2c445433;vertical-align:middle}tr:last-child td{border-bottom:0}tbody tr{transition:background .12s}tbody tr:hover{background:rgba(76,155,255,.045)}
.cliente{display:flex;align-items:center;gap:12px}
.av{width:38px;height:38px;border-radius:11px;flex:none;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:15px;color:#fff;border:1px solid rgba(255,255,255,.14);box-shadow:0 2px 8px rgba(0,0,0,.25)}
.nome{font-weight:600;font-size:15px}.mudo{color:var(--txt3);font-size:12.5px}.mono{font-family:Consolas,Menlo,monospace;font-size:12.5px}
.tag{display:inline-flex;align-items:center;gap:7px;border-radius:999px;padding:5px 12px;font-size:12.5px;font-weight:600;border:1px solid}
.tag.ativo{color:var(--verde);border-color:#1f6e45;background:rgba(43,209,126,.12)}.tag.expirado{color:var(--amarelo);border-color:#80670f;background:rgba(255,197,61,.11)}
.tag.bloqueado{color:var(--verm);border-color:#7a2630;background:rgba(255,91,107,.12)}
.online{display:inline-flex;align-items:center;gap:7px;color:var(--azul2);font-weight:600}.online .pt{background:var(--azul2);animation:pulse 1.8s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
.acoes{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}
.vazio{padding:56px 20px;text-align:center;color:var(--txt2);font-size:15px}
.veu{position:fixed;inset:0;background:rgba(4,12,18,.74);display:none;align-items:center;justify-content:center;z-index:30;padding:20px;backdrop-filter:blur(3px)}
.veu.on{display:flex;animation:fade .15s ease}@keyframes fade{from{opacity:0}to{opacity:1}}
.modal{background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--borda2);border-radius:18px;width:100%;max-width:470px;padding:26px;box-shadow:0 34px 90px rgba(0,0,0,.55);animation:pop .18s cubic-bezier(.2,.9,.3,1.2)}
@keyframes pop{from{opacity:0;transform:translateY(14px) scale(.97)}to{opacity:1;transform:none}}
.modal h2{margin:0 0 5px;font-size:20px}.modal p{margin:0 0 18px;color:var(--txt2)}
label{display:block;color:var(--txt2);font-size:12px;font-weight:600;margin:14px 0 6px;letter-spacing:.2px}
.campo{width:100%;background:var(--bg2);border:1px solid var(--borda);border-radius:10px;padding:11px 13px;outline:none;transition:.15s}
.linha{display:flex;gap:9px}.linha .campo{flex:1}.rodape{display:flex;gap:10px;justify-content:flex-end;margin-top:22px}
.chips{display:flex;gap:7px;flex-wrap:wrap}.chip{background:var(--bg2);border:1px solid var(--borda);border-radius:999px;padding:7px 14px;cursor:pointer;font-size:13px;transition:.13s}
.chip:hover{border-color:var(--borda2)}.chip.sel{background:linear-gradient(180deg,#1A5FB4,#124A8C);border-color:var(--azul2);color:#fff;font-weight:600}
.caixa{background:var(--bg2);border:1px dashed var(--borda2);border-radius:11px;padding:14px 16px;font-family:Consolas,Menlo,monospace;white-space:pre-wrap;word-break:break-all;line-height:1.7;font-size:13px}
#toasts{position:fixed;right:22px;bottom:22px;display:flex;flex-direction:column;gap:9px;z-index:50}
.toast{background:linear-gradient(180deg,#15385f,#102a49);border:1px solid #2F6FB8;border-radius:11px;padding:12px 17px;box-shadow:0 12px 34px rgba(0,0,0,.45);max-width:390px;animation:slide .22s ease}
.toast.erro{background:linear-gradient(180deg,#4a1f28,#38161d);border-color:var(--verm)}
@keyframes slide{from{opacity:0;transform:translateX(26px)}to{opacity:1;transform:none}}
.login{max-width:400px;margin:11vh auto 0;background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--borda2);border-radius:20px;padding:34px 32px;box-shadow:0 30px 80px rgba(0,0,0,.5)}
.login .logo{height:40px;margin:0 auto 22px}.login h1{margin:0 0 5px;font-size:23px;text-align:center}.login p{color:var(--txt2);margin:0 0 22px;text-align:center}
.aviso{background:#4a1f28;border:1px solid var(--verm);border-radius:10px;padding:10px 13px;margin-bottom:16px;color:#ffced2}
.check{display:flex;align-items:center;gap:10px;margin-top:16px;color:var(--txt);cursor:pointer;font-size:14px}.check input{width:18px;height:18px;accent-color:var(--azul)}
.prog{height:8px;background:var(--bg2);border:1px solid var(--borda);border-radius:999px;overflow:hidden;margin-top:14px;display:none}.prog>i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--azulc),var(--azul2));transition:width .15s}
.oculto{display:none}
.drop{display:flex;flex-direction:column;align-items:center;gap:6px;padding:22px 16px;border:1.5px dashed var(--borda2);border-radius:14px;background:var(--bg2);cursor:pointer;transition:.15s;text-align:center;margin-top:2px}
.drop:hover{border-color:var(--azul2);background:#1b3650}.drop.over{border-color:var(--azul2);background:#1d3e5c}
.drop.tem{border-style:solid;border-color:var(--azul2);background:rgba(76,155,255,.08)}
.drop .ic{font-size:24px;line-height:1}.drop .t{font-weight:600;word-break:break-all}.drop .s{color:var(--txt3);font-size:12.5px}
.progwrap{margin-top:14px;display:none}.progwrap .lbl{display:flex;justify-content:space-between;font-size:12.5px;color:var(--txt2);margin-bottom:6px}
.prog.on{display:block;margin-top:0}
.hist{margin:4px 0 2px;max-height:230px;overflow:auto}
.histr{display:flex;align-items:center;gap:10px;padding:10px 12px;border:1px solid var(--borda);border-radius:11px;margin-bottom:8px;background:var(--bg2)}
.histr .v{font-weight:700}.histr .meta{color:var(--txt3);font-size:12.5px}.histr .esp2{flex:1}
@media(max-width:1020px){.stats{grid-template-columns:repeat(2,1fr)}th:nth-child(4),td:nth-child(4){display:none}}
@media(max-width:680px){.stats{grid-template-columns:1fr}th:nth-child(5),td:nth-child(5){display:none}}
"""

_SCRIPT = r"""
const $=(s,r=document)=>r.querySelector(s);
function h(tag,attrs,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(attrs||{})){if(k==='class')e.className=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(v!==false&&v!=null)e.setAttribute(k,v)}
for(const k of kids.flat()){if(k==null||k===false)continue;e.append(k.nodeType?k:document.createTextNode(String(k)))}return e}
let DADOS={stats:{},users:[]},FILTRO='todos',BUSCA='',VERS={releases:[],atual:null},ADMINS=[];
function toast(msg,erro){const t=h('div',{class:'toast'+(erro?' erro':'')},msg);$('#toasts').append(t);setTimeout(()=>t.remove(),erro?6000:3500)}
async function api(caminho,corpo){const r=await fetch(caminho,{method:corpo?'POST':'GET',headers:{'Content-Type':'application/json','X-CSRF':CSRF},body:corpo?JSON.stringify(corpo):undefined,credentials:'same-origin'});
if(r.status===401){location.reload();throw new Error('sessão expirada')}const d=await r.json().catch(()=>({}));if(!r.ok||d.ok===false)throw new Error(d.mensagem||'Falha na operação');return d}
async function carregar(silencioso){try{DADOS=await api('/admin/api/users');desenhar()}catch(e){if(!silencioso)toast(e.message,true)}}
async function acao(corpo,fechar){try{const d=await api('/admin/api/acao',corpo);toast(d.mensagem);if(fechar!==false)fecharModal();await carregar();return true}catch(e){toast(e.message,true);return false}}
function dataBR(iso){if(!iso)return'';const[a,m,d]=iso.split('-');return d+'/'+m+'/'+a}
function iniciais(n){const p=(n||'?').replace(/[._-]/g,' ').trim().split(/\s+/);return(((p[0]||'')[0]||'')+((p[1]||'')[0]||'')||(n||'?')[0]).toUpperCase()}
function corAv(n){let x=0;for(const c of n)x=(x*31+c.charCodeAt(0))%360;return x}
function avatar(u){const a=h('div',{class:'av'},iniciais(u.username));const c=corAv(u.username);a.style.background='linear-gradient(135deg,hsl('+c+',58%,46%),hsl('+((c+40)%360)+',55%,34%))';return a}
function desenhar(){const s=DADOS.stats;const cards=[['todos','Licenças',s.total,'#B1BAD3'],['ativo','Ativas',s.ativos,'#22c55e'],['online','Online agora',s.online,'#4C9BFF'],['expirado','Expiradas',s.expirados,'#facc15'],['bloqueado','Bloqueadas',s.bloqueados,'#ff4d5e']];
$('#stats').replaceChildren(...cards.map(([k,r,n,c])=>h('div',{class:'stat'+(FILTRO===k?' sel':''),style:'--cor:'+c,onclick:()=>{FILTRO=k;desenhar()}},h('div',{class:'n'},n??0),h('div',{class:'r'},h('span',{class:'pt',style:'background:'+c}),r))));
const q=BUSCA.trim().toLowerCase();const lista=DADOS.users.filter(u=>{if(FILTRO==='online'&&!u.online)return false;if(['ativo','expirado','bloqueado'].includes(FILTRO)&&u.status!==FILTRO)return false;
return !q||[u.username,u.note,u.hwid||'',u.last_ip||''].join(' ').toLowerCase().includes(q)});
const corpo=$('#linhas');if(!lista.length){corpo.replaceChildren(h('tr',{},h('td',{colspan:6,class:'vazio'},DADOS.users.length?'Nenhuma licença corresponde ao filtro.':'Nenhuma licença ainda. Clique em "Nova licença" para criar a primeira.')));return}
corpo.replaceChildren(...lista.map(u=>{const rot={ativo:'Ativa',expirado:'Expirada',bloqueado:'Bloqueada'}[u.status];
let val=h('div',{},'Sem validade');if(u.valid_until){const d=u.dias_restantes;const cor=d<0?'var(--amarelo)':d<=5?'var(--amarelo)':'var(--txt3)';
val=h('div',{},dataBR(u.valid_until),h('div',{class:'mudo',style:'color:'+cor},d<0?'venceu há '+(-d)+' dia(s)':d===0?'vence hoje':'faltam '+d+' dia(s)'))}
const maq=u.hwid?h('div',{},h('span',{class:'mono'},u.hwid.slice(0,12)+'…'),h('div',{class:'mudo'},'vinculada')):h('div',{class:'mudo'},'livre — vincula no 1º login');
if(u.hwid_try)maq.append(h('div',{style:'margin-top:6px;color:var(--amarelo);font-size:12.5px'},'Outra máquina tentou entrar em '+u.hwid_try_at),h('button',{class:'btn mini',style:'margin-top:5px',onclick:()=>confirmar('Trocar a máquina de '+u.username+'?','Em '+u.hwid_try_at+' alguém com a senha certa tentou entrar de outro computador (ID '+u.hwid_try.slice(0,12)+'…'+(u.hwid_try_ip?', IP '+u.hwid_try_ip:'')+'). Se foi o próprio cliente (trocou de PC ou o ID mudou), aceite. O computador antigo deixa de funcionar.','Trocar para essa máquina',()=>acao({acao:'aceitar_hwid',uid:u.id}))},'Trocar para ela'));
const visto=u.online?h('div',{class:'online'},h('span',{class:'pt'}),'online'):h('div',{},u.last_seen||'nunca');
return h('tr',{},h('td',{},h('div',{class:'cliente'},avatar(u),h('div',{},h('div',{class:'nome'},u.username),u.note?h('div',{class:'mudo'},u.note):null,MASTER?h('div',{class:'mudo',style:'color:var(--azul2)'},'▸ '+u.dono):null))),
h('td',{},h('span',{class:'tag '+u.status},h('span',{class:'pt',style:'background:currentColor'}),rot)),h('td',{},val),h('td',{},maq),
h('td',{},visto,u.last_ip?h('div',{class:'mudo mono'},u.last_ip):null),
h('td',{},h('div',{class:'acoes'},h('button',{class:'btn mini',onclick:()=>modalRenovar(u)},'Renovar'),h('button',{class:'btn mini',onclick:()=>modalEditar(u)},'Editar'),
h('button',{class:'btn mini',disabled:!u.hwid,title:'Liberar para outro computador',onclick:()=>confirmar('Liberar a máquina de '+u.username+'?','A conta poderá ser vinculada a outro computador no próximo login. O computador atual é desconectado.','Liberar máquina',()=>acao({acao:'reset_hwid',uid:u.id}))},'Liberar máquina'),
u.status==='bloqueado'?h('button',{class:'btn mini',onclick:()=>acao({acao:'desbanir',uid:u.id})},'Desbloquear'):h('button',{class:'btn mini per',onclick:()=>confirmar('Bloquear '+u.username+'?','O bot dessa conta para em até 2 minutos e o login passa a ser recusado.','Bloquear',()=>acao({acao:'banir',uid:u.id}),true)},'Bloquear'))))}))}
function abrirModal(...kids){$('#modal').replaceChildren(...kids.filter(k=>k!=null));$('#veu').classList.add('on');const c=$('#modal input');if(c)c.focus()}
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
const donoSel=MASTER?h('select',{class:'campo'},...ADMINS.map(a=>h('option',{value:a.id,selected:a.id===u.owner_id?'selected':false},a.username+(a.master?' (mestre)':'')))):null;
abrirModal(h('h2',{},'Editar — '+u.username),h('p',{},'Criada em '+(u.created_at||'—')+(u.last_login?' · último login '+u.last_login:'')),h('label',{},'Validade'),v.no,h('label',{},'Nova senha'),
h('div',{class:'linha'},s,h('button',{class:'btn',onclick:()=>{s.value=senhaAleatoria()}},'Gerar')),h('label',{},'Observação'),n,h('label',{},'ID da máquina (HWID) — cole aqui o ID que o bot do cliente mostra para trocar'),hw,
MASTER?h('label',{},'Dono (admin responsável)'):null,donoSel,
h('div',{class:'rodape',style:'justify-content:space-between'},h('button',{class:'btn per',onclick:()=>confirmar('Excluir '+u.username+'?','A conta e o histórico dela são apagados. Não dá para desfazer.','Excluir de vez',()=>acao({acao:'excluir',uid:u.id}),true)},'Excluir conta'),
h('div',{style:'display:flex;gap:10px'},h('button',{class:'btn',onclick:fecharModal},'Cancelar'),h('button',{class:'btn pri',onclick:async()=>{try{if((v.valor()||null)!==(u.valid_until||null))await api('/admin/api/acao',{acao:'validade',uid:u.id,data:v.valor()});
if(hw.value.trim()!==(u.hwid||''))await api('/admin/api/acao',{acao:'definir_hwid',uid:u.id,hwid:hw.value.trim()});
if(n.value.trim()!==(u.note||''))await api('/admin/api/acao',{acao:'nota',uid:u.id,nota:n.value});if(s.value){await api('/admin/api/acao',{acao:'senha',uid:u.id,senha:s.value});toast('Nova senha: '+s.value)}
if(MASTER&&donoSel&&parseInt(donoSel.value)!==u.owner_id)await api('/admin/api/acao',{acao:'dono',uid:u.id,owner:parseInt(donoSel.value)});
toast('Alterações salvas.');fecharModal();carregar()}catch(e){toast(e.message,true)}}},'Salvar'))))}
async function carregarVersao(silencioso){try{VERS=await api('/admin/api/releases')}catch(e){if(!silencioso)VERS={releases:[],atual:null}}pintarVersao()}
function pintarVersao(){const b=$('#versao');if(!b)return;const a=VERS&&VERS.atual;b.textContent=a?('▲ Versão v'+a.version):('▲ Versão do app');
b.title=a?('Publicada: v'+a.version+' · '+a.size_mb+' MB · '+a.created_at):'Nenhuma versão publicada ainda'}
function removerVersao(r){confirmar('Remover a versão v'+r.version+'?','Os bots deixam de receber esta versão e o arquivo é apagado do servidor. Não dá para desfazer.','Remover versão',async()=>{try{const d=await api('/admin/api/release/remover',{id:r.id});toast(d.mensagem);await carregarVersao();modalVersao()}catch(e){toast(e.message,true)}},true)}
function proxVersao(v){const p=(v||'0').split('.').map(x=>parseInt(x)||0);p[p.length-1]++;return p.join('.')}
function mbFmt(b){return(b/1048576).toFixed(b<10485760?1:0)}
function modalVersao(){const a=VERS&&VERS.atual;
const info=a?h('div',{class:'caixa'},'Versão atual publicada:  v'+a.version+'\n'+a.size_mb+' MB  ·  enviada em '+a.created_at+(a.notes?'\n\nNotas: '+a.notes:'')):h('p',{},'Nenhuma versão publicada ainda. Os bots não recebem aviso de atualização até você publicar a primeira.');
const site=(SITE||location.origin).replace(/^https?:[/][/]/,'');
const como=h('p',{style:'font-size:13px;color:var(--txt2);margin:10px 0 0'},'Como chega ao cliente: o bot mostra o aviso "Nova versão" e, ao clicar, abre '+site+' no navegador para baixar o arquivo. O link é gerado pelo bot e vale 30 minutos.');
const file=h('input',{type:'file',class:'oculto',accept:'.exe,.rar,.zip'});
const dIc=h('div',{class:'ic'},'⬆'),dT=h('div',{class:'t'},'Clique ou arraste o arquivo aqui'),dS=h('div',{class:'s'},'.exe, .rar ou .zip do bot');
const drop=h('div',{class:'drop'},dIc,dT,dS,file);
function mostrar(){const f=file.files[0];if(f){drop.classList.add('tem');dIc.textContent='✅';dT.textContent=f.name;dS.textContent=mbFmt(f.size)+' MB — clique para trocar'}else{drop.classList.remove('tem');dIc.textContent='⬆';dT.textContent='Clique ou arraste o arquivo aqui';dS.textContent='.exe, .rar ou .zip do bot'}}
drop.addEventListener('click',()=>file.click());file.addEventListener('change',mostrar);
drop.addEventListener('dragover',e=>{e.preventDefault();drop.classList.add('over')});drop.addEventListener('dragleave',()=>drop.classList.remove('over'));
drop.addEventListener('drop',e=>{e.preventDefault();drop.classList.remove('over');if(e.dataTransfer.files.length){file.files=e.dataTransfer.files;mostrar()}});
const v=h('input',{class:'campo',placeholder:a?('maior que v'+a.version+' — ex.: '+proxVersao(a.version)):'ex.: 2.2.0'}),nt=h('input',{class:'campo',placeholder:'o que mudou nesta versão (opcional)',maxlength:500});
const pbar=h('i',{}),pEst=h('span',{},'Enviando...'),pMb=h('span',{}),prog=h('div',{class:'progwrap'},h('div',{class:'lbl'},pEst,pMb),h('div',{class:'prog on'},pbar)),bt=h('button',{class:'btn pri'},'Publicar versão');
function enviar(){const f=file.files[0];if(!f)return toast('Escolha o arquivo do bot (.exe, .rar ou .zip).',true);if(!/^\d+(\.\d+){0,3}$/.test(v.value.trim()))return toast('Versão no formato 2.2.0',true);
const fd=new FormData();fd.append('file',f);fd.append('version',v.value.trim());fd.append('notes',nt.value);fd.append('mandatory','1');
bt.disabled=true;bt.textContent='Enviando...';prog.style.display='block';const tot=f.size;const x=new XMLHttpRequest();x.open('POST','/admin/api/release');x.setRequestHeader('X-CSRF',CSRF);
x.upload.onprogress=e=>{const p=e.lengthComputable&&e.total?e.loaded/e.total:(tot?e.loaded/tot:0);const pc=Math.min(100,Math.round(p*100));pbar.style.width=pc+'%';pEst.textContent=pc>=100?'Processando no servidor...':'Enviando...  '+pc+'%';pMb.textContent=mbFmt(e.loaded)+' / '+mbFmt(tot)+' MB'};
x.onload=async()=>{bt.disabled=false;bt.textContent='Publicar versão';let d={};try{d=JSON.parse(x.responseText)}catch(e){}if(x.status<300&&d.ok!==false){toast(d.mensagem||'Publicado.');await carregarVersao();modalVersao();carregar()}else{prog.style.display='none';console.error('upload falhou',x.status,x.responseText);var dica=x.status===413?' O arquivo passou do limite do servidor — ajuste client_max_body_size no nginx.':(x.status===0||x.status===502||x.status===504)?' Conexao caiu/tempo esgotado no servidor (arquivo grande). Veja o log do nginx.':' Veja o log do nginx.';toast(d.mensagem||('Falha ao enviar (HTTP '+x.status+').'+dica),true)}};
x.onerror=()=>{bt.disabled=false;bt.textContent='Publicar versão';prog.style.display='none';toast('Falha de rede no envio.',true)};x.send(fd)}
bt.addEventListener('click',enviar);
const lista=(VERS&&VERS.releases&&VERS.releases.length)?h('div',{},h('label',{},'Histórico de versões ('+VERS.releases.length+')'),h('div',{class:'hist'},...VERS.releases.map(r=>h('div',{class:'histr'},h('span',{class:'v'},'v'+r.version),h('span',{class:'meta'},r.size_mb+' MB · '+r.created_at),h('span',{class:'esp2'}),h('button',{class:'btn mini per',onclick:()=>removerVersao(r)},'Remover'))))):null;
abrirModal(h('h2',{},'Versão do aplicativo'),info,como,h('label',{},'Arquivo do bot'),drop,h('label',{},'Número da versão'),v,h('label',{},'Notas da versão'),nt,
h('p',{style:'font-size:13px;color:var(--txt2);margin:14px 0 0'},'Toda versão é obrigatória: quem estiver na versão antiga não consegue usar o bot até baixar a nova.'),prog,lista,h('div',{class:'rodape'},h('button',{class:'btn',onclick:fecharModal},'Cancelar'),bt))}
async function carregarAdmins(sil){try{const d=await api('/admin/api/admins');ADMINS=d.admins||[]}catch(e){if(!sil)toast(e.message,true)}}
function desenharAdmins(){const corpo=$('#linhasAdm');if(!corpo)return;const q=BUSCA.trim().toLowerCase();
const lista=ADMINS.filter(a=>!q||(a.username+' '+(a.note||'')).toLowerCase().includes(q));
if(!lista.length){corpo.replaceChildren(h('tr',{},h('td',{colspan:5,class:'vazio'},ADMINS.length?'Nenhum admin corresponde à busca.':'Nenhum admin ainda. Clique em "+ Novo admin".')));return}
corpo.replaceChildren(...lista.map(a=>h('tr',{},
h('td',{},h('div',{class:'cliente'},avatar({username:a.username}),h('div',{},h('div',{class:'nome'},a.username+(a.master?' ⭐':'')),a.note?h('div',{class:'mudo'},a.note):(a.master?h('div',{class:'mudo'},'gestor (controlado pelo servidor)'):null)))),
h('td',{},h('span',{class:'tag ativo'},h('span',{class:'pt',style:'background:currentColor'}),a.licencas+' licença(s)')),
h('td',{},a.created_at||'—'),
h('td',{},a.last_login||h('span',{class:'mudo'},'nunca entrou')),
h('td',{},h('div',{class:'acoes'},a.master?h('span',{class:'mudo'},'—'):h('button',{class:'btn mini',onclick:()=>modalEditarAdmin(a)},'Editar'))))))}
function modalNovoAdmin(){const u=h('input',{class:'campo',placeholder:'ex.: revenda_joao',maxlength:60}),s=h('input',{class:'campo',value:senhaAleatoria()}),n=h('input',{class:'campo',placeholder:'opcional — nome da pessoa, contato...',maxlength:200});
abrirModal(h('h2',{},'Novo admin'),h('p',{},'Ele entra no painel com este usuário e senha, e começa sem nenhuma licença.'),h('label',{},'Usuário'),u,h('label',{},'Senha'),
h('div',{class:'linha'},s,h('button',{class:'btn',onclick:()=>{s.value=senhaAleatoria()}},'Gerar')),h('label',{},'Observação'),n,
rodape(h('button',{class:'btn pri',onclick:async()=>{try{const d=await api('/admin/api/admin',{acao:'criar',usuario:u.value.trim(),senha:s.value,nota:n.value});toast(d.mensagem);await carregarAdmins();desenharAdmins();modalAdminCriado(u.value.trim(),s.value)}catch(e){toast(e.message,true)}}},'Criar admin')))}
function modalAdminCriado(usuario,senha){const txt='Painel: '+location.origin+'/admin\nUsuário: '+usuario+'\nSenha: '+senha;
abrirModal(h('h2',{},'Admin criado'),h('p',{},'Envie estes dados para a pessoa. A senha não será mostrada de novo.'),h('div',{class:'caixa'},txt),
h('div',{class:'rodape'},h('button',{class:'btn',onclick:()=>navigator.clipboard.writeText(txt).then(()=>toast('Copiado.'),()=>toast('Não consegui copiar.',true))},'Copiar'),h('button',{class:'btn pri',onclick:fecharModal},'Concluir')))}
function modalEditarAdmin(a){const s=h('input',{class:'campo',placeholder:'deixe vazio para não trocar'}),n=h('input',{class:'campo',value:a.note||'',maxlength:200}),pv=h('input',{type:'checkbox'});if(a.pode_versao)pv.checked=true;
abrirModal(h('h2',{},'Editar admin — '+a.username),h('p',{},a.licencas+' licença(s) · criado em '+(a.created_at||'—')),h('label',{},'Nova senha'),
h('div',{class:'linha'},s,h('button',{class:'btn',onclick:()=>{s.value=senhaAleatoria()}},'Gerar')),h('label',{},'Observação'),n,
h('label',{class:'check'},pv,'Pode publicar versão do app'),
h('div',{class:'rodape',style:'justify-content:space-between'},h('button',{class:'btn per',onclick:()=>confirmar('Excluir o admin '+a.username+'?','As '+a.licencas+' licença(s) dele passam para o gestor. O admin é removido e desconectado na hora.','Excluir admin',async()=>{try{const d=await api('/admin/api/admin',{acao:'excluir',aid:a.id});toast(d.mensagem);await carregarAdmins();desenharAdmins();fecharModal()}catch(e){toast(e.message,true)}},true)},'Excluir admin'),
h('div',{style:'display:flex;gap:10px'},h('button',{class:'btn',onclick:fecharModal},'Cancelar'),h('button',{class:'btn pri',onclick:async()=>{try{if(n.value.trim()!==(a.note||''))await api('/admin/api/admin',{acao:'nota',aid:a.id,nota:n.value});if(pv.checked!==!!a.pode_versao)await api('/admin/api/admin',{acao:'versao',aid:a.id,valor:pv.checked?1:0});if(s.value)await api('/admin/api/admin',{acao:'senha',aid:a.id,senha:s.value});toast('Salvo.'+(s.value?' Nova senha: '+s.value:''));await carregarAdmins();desenharAdmins();fecharModal()}catch(e){toast(e.message,true)}}},'Salvar'))))}
const bvers=$('#versao');if(bvers){bvers.addEventListener('click',modalVersao);carregarVersao(true)}
if(MASTER){
const bn=$('#novoAdmin');if(bn)bn.addEventListener('click',modalNovoAdmin);
const ba=$('#buscaAdm');if(ba)ba.addEventListener('input',e=>{BUSCA=e.target.value;desenharAdmins()});
carregarAdmins(true).then(desenharAdmins);
setInterval(()=>{if(!$('#veu').classList.contains('on')){carregarAdmins(true).then(desenharAdmins);if(bvers)carregarVersao(true)}},15000);
}else{
const bb=$('#busca');if(bb)bb.addEventListener('input',e=>{BUSCA=e.target.value;desenhar()});
const bnv=$('#nova');if(bnv)bnv.addEventListener('click',modalNova);
carregar();
setInterval(()=>{if(!$('#veu').classList.contains('on')){carregar(true);if(bvers)carregarVersao(true)}},15000);
}
$('#veu').addEventListener('mousedown',e=>{if(e.target.id==='veu')fecharModal()});document.addEventListener('keydown',e=>{if(e.key==='Escape')fecharModal()});
"""


def _cabecalho(titulo: str, extra_head: str = "") -> str:
    return (f"<!doctype html><html lang='pt-br'><head><meta charset='utf-8'>{extra_head}"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'><title>{html.escape(titulo)}</title>"
            f"<style>{_ESTILO}</style></head><body>")


_LOGO_URI = "data:image/png;base64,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"
_MARCA = (f"<img src='{_LOGO_URI}' alt='Stake' class='logo'>"
          "<span class='selo'>BOT PRO</span>")


# ───────────────────────── página de download da atualização ─────────────────────────
@app.get("/")
def raiz():
    # quem digitar só o endereço do site de download cai na página certa
    return RedirectResponse("/atualizacao", status_code=302)


def _pagina_simples(titulo: str, miolo: str, extra_head: str = "") -> HTMLResponse:
    return _resposta_html(_cabecalho(titulo, extra_head) + f"<div class='login'><img src='{_LOGO_URI}' alt='Stake' class='logo'>"
                          f"{miolo}</div></body></html>")


def _nome_download(r) -> str:
    """Nome do arquivo que o cliente recebe, com o número da versão."""
    return f"StakeBot-{r['version']}{os.path.splitext(r['filename'])[1] or '.exe'}"


@app.get("/atualizacao", response_class=HTMLResponse)
def pagina_atualizacao(t: str = ""):
    """Página que o bot abre no navegador do cliente para ele baixar a versão nova."""
    r = _release_atual()
    if not r:
        return _pagina_simples("Atualização — STAKE BOT", "<h1>Nenhuma versão publicada</h1>"
                               "<p>Ainda não há atualização disponível.</p>")
    if not _ticket_valido(t):
        return _pagina_simples("Atualização — STAKE BOT", "<h1>Link expirado</h1>"
                               "<p>Abra o bot e clique em <b>Nova versão</b> no topo da tela para abrir um link novo.</p>")
    link = "/atualizacao/baixar?t=" + html.escape(t, quote=True)
    mb = max(1, round(r["size"] / 1048576))
    arquivo, versao = html.escape(_nome_download(r)), html.escape(r["version"])
    if arquivo.lower().endswith(".exe"):
        passo_abrir = f"<li>Abra o arquivo novo: <b>{arquivo}</b> (versão {versao}).</li>"
    else:  # .rar / .zip
        passo_abrir = (f"<li>Extraia o arquivo <b>{arquivo}</b> (botão direito &rarr; Extrair; "
                       f"se não abrir, instale o WinRAR ou o 7-Zip).</li>"
                       f"<li>Abra o bot que está dentro da pasta extraída (versão {versao}).</li>")
    notas = (f"<label>O que mudou</label><div class='caixa' style='font-family:inherit;word-break:normal;margin-bottom:18px'>"
             f"{html.escape(r['notes'])}</div>") if r["notes"] else ""
    return _pagina_simples(
        f"Atualização v{r['version']} — STAKE BOT",
        f"<h1>Nova versão {html.escape(r['version'])}</h1>"
        f"<p>O download começa sozinho em instantes ({mb} MB).</p>{notas}"
        f"<a class='btn pri' href='{link}' style='display:block;text-align:center;text-decoration:none;padding:12px'>"
        f"Baixar agora</a>"
        f"<label style='margin-top:22px'>Como atualizar</label>"
        f"<ol style='margin:0;padding:14px 16px 14px 36px;background:var(--bg2);border:1px solid var(--borda2);"
        f"border-radius:11px;line-height:1.75;font-size:14px'>"
        f"<li>Espere o download terminar.</li>"
        f"<li>Feche o bot que está aberto.</li>"
        f"<li><b>Exclua a versão antiga</b> do seu computador.</li>"
        f"{passo_abrir}"
        f"<li>Entre com o mesmo usuário e senha de sempre.</li></ol>"
        f"<p style='margin:14px 0 0;font-size:13px'>Se o Windows ou o navegador avisar que o arquivo não é comum, "
        f"escolha <b>Manter</b> / <b>Executar assim mesmo</b>.</p>",
        extra_head=f"<meta http-equiv='refresh' content='2;url={link}'>")


@app.get("/atualizacao/baixar")
def baixar_atualizacao(t: str = ""):
    r = _release_atual()
    if not r or not _ticket_valido(t):
        return RedirectResponse("/atualizacao", status_code=303)
    caminho = RELEASES_DIR / r["filename"]
    if not caminho.is_file():
        return _pagina_simples("Atualização — STAKE BOT", "<h1>Arquivo indisponível</h1>"
                               "<p>O arquivo desta versão não está no servidor. Avise o suporte.</p>")
    return FileResponse(str(caminho), filename=_nome_download(r), media_type="application/octet-stream",
                        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@app.get("/admin", response_class=HTMLResponse)
def admin_home(request: Request, msg: str = ""):
    if not ADMIN_PASSWORD:
        return _resposta_html(_cabecalho("Painel desativado") + "<div class='login'><h1>Painel desativado</h1>"
                              "<p>Defina a variável de ambiente <b>ADMIN_PASSWORD</b> e reinicie o servidor.</p></div></body></html>")
    ctx = _admin_ctx(request)
    if not ctx:
        aviso = f"<div class='aviso'>{html.escape(msg)}</div>" if msg else ""
        return _resposta_html(
            _cabecalho("Entrar — Licenças") + f"<div class='login'><img src='{_LOGO_URI}' alt='Stake' class='logo'>"
            f"<h1>Painel de licenças</h1><p>Entre com seu usuário e senha de administrador.</p>{aviso}"
            f"<form method='post' action='/admin/login'><label>Usuário</label>"
            f"<input class='campo' type='text' name='usuario' autocomplete='username' autofocus required>"
            f"<label style='margin-top:14px'>Senha</label>"
            f"<input class='campo' type='password' name='senha' autocomplete='current-password' required>"
            f"<button class='btn pri' style='width:100%;margin-top:16px;padding:12px'>Entrar</button></form></div></body></html>")
    csrf = ctx["csrf"]
    nonce = secrets.token_urlsafe(16)

    def _topo(sub):
        return (f"<div class='topo'>{_MARCA}<span class='sub'>{sub}</span><span class='esp'></span>"
                f"<form method='post' action='/admin/sair' style='margin:0'><input type='hidden' name='csrf' value='{html.escape(csrf)}'>"
                f"<button class='btn'>Sair</button></form></div>")

    if ctx["master"]:
        # GESTOR: administra apenas os admins (+ versão do app). Sem painel de licenças.
        miolo = (_topo(f"Gestor de admins — {html.escape(ctx['user'])}")
                 + "<div class='wrap'>"
                   "<div class='barra'><input class='busca' id='buscaAdm' placeholder='Buscar admin...'>"
                   "<button class='btn' id='versao'>&#9650; Versão do app</button>"
                   "<button class='btn pri' id='novoAdmin'>+ Novo admin</button></div>"
                   "<div class='painel'><table><thead><tr><th>Admin</th><th>Licenças</th><th>Criado</th>"
                   "<th>Último acesso</th><th style='text-align:right'>Ações</th></tr></thead>"
                   "<tbody id='linhasAdm'><tr><td colspan='5' class='vazio'>Carregando...</td></tr></tbody></table></div></div>")
    else:
        # ADMIN COMUM: painel só com as próprias licenças (+ versão do app se tiver permissão).
        btn_versao = "<button class='btn' id='versao'>&#9650; Versão do app</button>" if ctx["versao"] else ""
        miolo = (_topo(f"Olá, {html.escape(ctx['user'])}")
                 + "<div class='wrap'><div class='stats' id='stats'></div>"
                   "<div class='barra'><input class='busca' id='busca' placeholder='Buscar por usuário, observação, máquina ou IP...'>"
                   f"{btn_versao}"
                   "<button class='btn pri' id='nova'>+ Nova licença</button></div>"
                   "<div class='painel'><table><thead><tr><th>Usuário</th><th>Situação</th><th>Validade</th><th>Máquina</th>"
                   "<th>Último acesso</th><th style='text-align:right'>Ações</th></tr></thead><tbody id='linhas'>"
                   "<tr><td colspan='6' class='vazio'>Carregando...</td></tr></tbody></table></div></div>")
    corpo = (_cabecalho("Licenças — STAKE BOT") + miolo
             + "<div class='veu' id='veu'><div class='modal' id='modal'></div></div><div id='toasts'></div>"
             + f"<script nonce='{nonce}'>const CSRF={_json.dumps(csrf)};const MASTER={_json.dumps(ctx['master'])};"
               f"const VERSAO={_json.dumps(ctx['versao'])};const EU={_json.dumps(ctx['user'])};const SITE={_json.dumps(ATUALIZACAO_URL)};{_SCRIPT}</script></body></html>")
    return _resposta_html(corpo, nonce)


@app.get("/admin/api/users")
def admin_api_users(request: Request):
    ctx, erro = _checa_admin(request)
    if erro:
        return erro
    with _db() as con:
        donos = {a["id"]: a["username"] for a in con.execute("SELECT id, username FROM admins")}
        if ctx["master"]:
            rows = con.execute("SELECT * FROM users ORDER BY username COLLATE NOCASE").fetchall()
        else:
            rows = con.execute("SELECT * FROM users WHERE owner_id = ? ORDER BY username COLLATE NOCASE",
                               (ctx["aid"],)).fetchall()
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
            "owner_id": u["owner_id"], "dono": donos.get(u["owner_id"], "—"),
        })
    return {"ok": True, "stats": st, "users": users, "master": ctx["master"], "eu": ctx["user"]}


@app.post("/admin/api/acao")
async def admin_api_acao(request: Request):
    ctx, erro = _checa_admin(request)
    if erro:
        return erro
    try:
        dados = _json.loads((await request.body()) or b"{}")
        if not isinstance(dados, dict):
            raise ValueError("Requisição inválida.")
        return {"ok": True, "mensagem": _executar_acao(dados, ctx)}
    except (ValueError, TypeError) as e:
        return _erro(400, "dados_invalidos", str(e) or "Dados inválidos.")


@app.post("/admin/api/release")
async def admin_api_release(request: Request, version: str = Form(...),
                            mandatory: str = Form("0"), notes: str = Form(""),
                            file: UploadFile = File(...)):
    ctx, erro = _checa_admin(request, exige_versao=True)
    if erro:
        return erro
    version = version.strip()
    if not _versao_valida(version):
        return _erro(400, "versao_invalida", "Versão no formato 2.1.0")
    if _release_atual() and _versao_tupla(version) <= _versao_tupla(_release_atual()["version"]):
        return _erro(400, "versao_antiga", "A versão precisa ser MAIOR que a atual publicada.")
    import os as _os
    orig = _os.path.basename((file.filename or "StakeBot.exe").replace("\\", "/"))[:120] or "StakeBot.exe"
    ext = _os.path.splitext(orig)[1].lower() or ".exe"
    if ext not in (".exe", ".zip", ".rar"):
        return _erro(400, "formato", "Envie um arquivo .exe, .rar ou .zip.")
    filename = "stakebot-" + version + ext
    destino = RELEASES_DIR / filename
    sha, tam = hashlib.sha256(), 0
    try:
        with open(destino, "wb") as out:
            while True:
                chunk = await file.read(1 << 20)
                if not chunk:
                    break
                tam += len(chunk)
                if tam > 2048 * (1 << 20):
                    out.close(); destino.unlink(missing_ok=True)
                    return _erro(413, "muito_grande", "Arquivo acima de 2 GB.")
                sha.update(chunk); out.write(chunk)
    except Exception as e:
        destino.unlink(missing_ok=True)
        return _erro(500, "falha_gravar", f"Falha ao salvar: {e}")
    if tam == 0:
        destino.unlink(missing_ok=True)
        return _erro(400, "vazio", "Arquivo vazio.")
    with _db() as con:
        con.execute("INSERT INTO releases (version, filename, orig_name, sha256, size, mandatory, notes, created_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (version, filename, orig, sha.hexdigest(), tam, 1,
                     notes.strip()[:500], _agora_txt()))
    return {"ok": True, "mensagem": f"Versão {version} publicada ({tam // 1048576} MB)."}


@app.get("/admin/api/releases")
def admin_api_releases(request: Request):
    """Lista todas as versões publicadas (para o painel mostrar o que está guardado)."""
    ctx, erro = _checa_admin(request, exige_versao=True)
    if erro:
        return erro
    with _db() as con:
        rows = con.execute("SELECT * FROM releases ORDER BY id DESC").fetchall()
    rels = [{
        "id": r["id"], "version": r["version"], "size": r["size"],
        "size_mb": round(r["size"] / 1048576, 1), "mandatory": True,
        "notes": r["notes"], "orig_name": r["orig_name"], "created_at": (r["created_at"] or "")[:16],
    } for r in rows]
    return {"ok": True, "releases": rels, "atual": rels[0] if rels else None}


@app.post("/admin/api/release/remover")
async def admin_api_release_remover(request: Request):
    """Apaga uma versão publicada (linha no banco + arquivo em releases/)."""
    ctx, erro = _checa_admin(request, exige_versao=True)
    if erro:
        return erro
    try:
        dados = _json.loads((await request.body()) or b"{}")
        rid = int(dados.get("id"))
    except Exception:
        return _erro(400, "dados_invalidos", "Versão inválida.")
    with _db() as con:
        r = con.execute("SELECT * FROM releases WHERE id=?", (rid,)).fetchone()
        if not r:
            return _erro(404, "nao_achou", "Versão não encontrada.")
        con.execute("DELETE FROM releases WHERE id=?", (rid,))
    try:
        (RELEASES_DIR / r["filename"]).unlink(missing_ok=True)
    except Exception:
        pass
    return {"ok": True, "mensagem": f"Versão {r['version']} removida."}


@app.get("/admin/api/admins")
def admin_api_admins(request: Request):
    """Lista os admins (só o mestre)."""
    ctx, erro = _checa_admin(request, exige_master=True)
    if erro:
        return erro
    with _db() as con:
        rows = con.execute("SELECT * FROM admins ORDER BY is_master DESC, username COLLATE NOCASE").fetchall()
        cont = {r["owner_id"]: r["n"] for r in con.execute("SELECT owner_id, COUNT(*) n FROM users GROUP BY owner_id")}
    admins = [{
        "id": a["id"], "username": a["username"], "master": bool(a["is_master"]), "note": a["note"],
        "created_at": (a["created_at"] or "")[:16], "last_login": (a["last_login"] or "")[:16] or None,
        "licencas": cont.get(a["id"], 0), "pode_versao": bool(a["pode_versao"]),
    } for a in rows]
    return {"ok": True, "admins": admins}


@app.post("/admin/api/admin")
async def admin_api_admin(request: Request):
    """Cria/edita/remove um admin (só o mestre)."""
    ctx, erro = _checa_admin(request, exige_master=True)
    if erro:
        return erro
    try:
        dados = _json.loads((await request.body()) or b"{}")
        if not isinstance(dados, dict):
            raise ValueError("Requisição inválida.")
        return {"ok": True, "mensagem": _executar_admin(dados, ctx)}
    except (ValueError, TypeError) as e:
        return _erro(400, "dados_invalidos", str(e) or "Dados inválidos.")


@app.post("/admin/login")
async def admin_login(request: Request):
    chave = (_ip(request), "__admin__")
    if _bloqueado(chave):
        return RedirectResponse("/admin?msg=Muitas+tentativas.+Aguarde+alguns+minutos.", status_code=303)
    f = await _form(request)
    usuario, senha = f.get("usuario", "").strip(), f.get("senha", "")
    adm = _admin_por_login(usuario, senha)
    if not adm:
        _registrar_falha(chave)
        return RedirectResponse("/admin?msg=Usu%C3%A1rio+ou+senha+incorretos.", status_code=303)
    _limpar_falhas(chave)
    with _db() as con:
        con.execute("UPDATE admins SET last_login = ? WHERE id = ?", (_agora_txt(), adm["id"]))
    tok, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    with _lock:
        _admin_sessoes[tok] = {"csrf": csrf, "exp": time.time() + ADMIN_SESSAO_S,
                               "aid": adm["id"], "master": bool(adm["is_master"]), "user": adm["username"],
                               "versao": bool(adm["is_master"] or adm["pode_versao"])}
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
