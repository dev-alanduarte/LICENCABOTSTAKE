# Servidor de licença — STAKE BOT

Passo a passo para colocar o servidor na VPS (Ubuntu/Debian) com HTTPS.
Troque `licenca.seudominio.com` pelo seu domínio e `SENHA-FORTE-AQUI` por uma senha de admin de verdade.

## 1. Apontar o domínio

No painel do seu domínio, crie um registro **A** de `licenca.seudominio.com` para o IP da VPS.

## 2. Copiar os arquivos

Envie a pasta `servidor_licenca` para a VPS, por exemplo em `/opt/servidor_licenca`.

## 3. Instalar

```bash
sudo apt update && sudo apt install -y python3-venv caddy
cd /opt/servidor_licenca
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

## 4. Deixar rodando sempre (systemd)

Crie o arquivo `/etc/systemd/system/licenca.service`:

```ini
[Unit]
Description=Servidor de licenca STAKE BOT
After=network.target

[Service]
WorkingDirectory=/opt/servidor_licenca
Environment=ADMIN_PASSWORD=SENHA-FORTE-AQUI
ExecStart=/opt/servidor_licenca/venv/bin/uvicorn servidor:app --host 127.0.0.1 --port 8000
Restart=always

[Install]
WantedBy=multi-user.target
```

```bash
sudo chmod 600 /etc/systemd/system/licenca.service   # o arquivo contém a senha do admin
sudo systemctl daemon-reload
sudo systemctl enable --now licenca
```

## 5. HTTPS (Caddy)

Edite `/etc/caddy/Caddyfile` e deixe só isto:

```
licenca.seudominio.com {
    reverse_proxy 127.0.0.1:8000
}
```

```bash
sudo systemctl reload caddy
```

O Caddy emite e renova o certificado sozinho. As portas 80 e 443 precisam estar liberadas no firewall da VPS.

## 6. Testar

- Abra `https://licenca.seudominio.com/api/ping` — deve aparecer `{"ok":true}`.
- Abra `https://licenca.seudominio.com/admin`, entre com a senha de admin e crie uma conta.

## 7. Ligar a licença no bot

No `BOT_SKATE.py`, procure a linha `LICENCA_SERVIDOR = ""` e coloque o endereço:

```python
LICENCA_SERVIDOR = "https://licenca.seudominio.com"
```

Com essa linha vazia a licença fica desligada e o bot abre sem pedir login.

## Uso do painel

- **Indicadores no topo:** total de licenças, ativas, online agora, expiradas e bloqueadas. Clicar em um deles filtra a lista.
- **Busca:** por usuário, observação, máquina ou IP.
- **+ Nova licença:** usuário, senha (já vem uma gerada), validade (7 dias, 30 dias, 90 dias, 1 ano, sem validade ou uma data) e observação. Ao criar, o painel mostra os dados para copiar e enviar ao cliente.
- **Renovar:** soma 7, 30, 90 ou 365 dias. Se a licença já venceu, conta a partir de hoje; se ainda vale, soma à data atual.
- **Editar:** muda validade, senha e observação; também é onde fica "Excluir conta".
- **Liberar máquina:** desvincula o computador, para o cliente entrar de outro PC no próximo login. O computador antigo é desconectado.
- **Bloquear:** derruba a conta; o bot do cliente para no próximo sinal de vida (até 2 minutos).

A lista se atualiza sozinha a cada 15 segundos.

## Backup

Todos os dados ficam no arquivo `licencas.db`, na pasta do servidor. Copie esse arquivo de tempos em tempos.
