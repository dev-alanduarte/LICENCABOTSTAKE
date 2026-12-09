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
Environment=ADMIN_USER=admin
# opcional: nome do admin comum que recebe as licenças antigas (padrão: operacao)
Environment=OPERACAO_USER=operacao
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
- Abra `https://licenca.seudominio.com/admin`, entre com **usuário `admin`** (ou o que você pôs em `ADMIN_USER`) e a senha de `ADMIN_PASSWORD`. Você cai na tela do **gestor** (lista de admins). As licenças são gerenciadas entrando como um admin comum — veja a seção "Admins" abaixo.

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

## Admins (gestor + admins comuns)

O login do painel agora é por **usuário + senha**. Há dois papéis **separados**:

- **Gestor** (o admin-mestre, que é você): usuário em `ADMIN_USER` (padrão `admin`), senha em `ADMIN_PASSWORD`. O painel dele é só a **lista de admins** — ele **cria/edita/remove admins** e **publica a versão do app**. O gestor **não** vê nem mexe em licenças. Para trocar o usuário/senha do gestor, altere as variáveis no `licenca.service` e rode `sudo systemctl restart licenca`.
- **Admins comuns** (ex.: `operacao`, revendas): criados pelo gestor. Cada um entra com o próprio usuário/senha e vê **só o painel das próprias licenças** — não enxerga as dos outros admins e **não** controla admins nem publica versão.

Como usar (como gestor):

- **Criar um admin:** botão **+ Novo admin**. O painel mostra usuário/senha e o endereço para você enviar à pessoa.
- **Trocar a senha de um admin / observação:** **Editar** na linha do admin.
- **Deixar um admin publicar versão do app:** em **Editar**, marque **"Pode publicar versão do app"**. Esse admin passa a ter o botão **Versão do app** no painel dele (continua sem poder criar/remover outros admins). O `operacao` já vem com essa permissão ligada quando é criado na migração; se o seu `operacao` é anterior a esta atualização, marque a opção uma vez.
- **Excluir um admin:** **Editar → Excluir admin**. As licenças dele voltam automaticamente para o `operacao`/gestor (nada é perdido). Trocar a senha ou excluir **desconecta** o admin na hora.

Gerenciar licenças é feito **entrando como um admin comum** (ex.: `operacao`), onde fica o painel de licenças (criar, renovar, bloquear, liberar máquina, etc.).

> **Ao atualizar para esta versão**, as suas licenças antigas (as 29) passam automaticamente para um admin comum chamado **`operacao`**. Faça assim:
> 1. Entre no painel como **gestor** (usuário `admin` ou seu `ADMIN_USER`, senha de sempre).
> 2. Em **Editar** na linha do `operacao`, defina uma **senha** para ele.
> 3. Saia e entre como **`operacao`** com essa senha — lá estão as 29 licenças.
>
> Para dar licenças a uma revenda, crie o admin dela e, por enquanto, ela cria as próprias licenças (cada admin é isolado).

## Atualização do bot (versões)

O servidor também distribui as versões novas do bot, para você não precisar mandar o arquivo para cada cliente.

**Uma vez só, na VPS:** libere upload grande no nginx. Edite `/etc/nginx/sites-available/licenca.verificauto.tech` e, dentro de cada bloco `server { ... }`, acrescente a linha:

```
    client_max_body_size 600m;
```

Depois: `sudo nginx -t && sudo systemctl reload nginx`. Sem isso, o envio do `.exe` pelo painel falha (o nginx só aceita 1 MB por padrão).

**Para publicar uma versão:** no painel, clique em **Versão do app**, escolha o arquivo (`.exe`, `.rar` ou `.zip`), informe o número (ex.: `2.2.0`, sempre maior que o atual) e, se quiser, as notas. **Toda versão publicada é obrigatória.** Se uma versão sair com problema, use **Remover** no histórico: os clientes voltam a poder usar a que já têm.

**O que o cliente vê:** ao abrir o bot (ou em até 10 minutos, se ele já estiver aberto) aparece o aviso de nova versão. Se ele clicar em "Baixar atualização", o navegador abre a página `/atualizacao` do servidor e o download começa sozinho; depois é só fechar o bot e abrir o arquivo novo (`StakeBot-2.2.0.exe`) no lugar do antigo. Não existe "Agora não": a outra opção é "Fechar o bot". Quem está na versão antiga não consegue executar; ao clicar em baixar, o bot abre a página e fecha.

O link da página é gerado na hora para quem está logado no bot e vale por 30 minutos. Quem abrir `/atualizacao` sem esse link (ou com ele vencido) vê "Link expirado" e não baixa nada — basta clicar de novo em **Nova versão** no bot.

**Site de download em outro endereço (opcional):** para a página abrir em `https://update.seudominio.com` em vez do endereço da licença:

1. Crie o registro **A** `update` apontando para o IP da VPS.
2. No nginx, acrescente `update.seudominio.com` ao `server_name` do site da licença e emita o certificado: `sudo certbot --nginx -d update.seudominio.com`.
3. No `licenca.service`, acrescente `Environment=ATUALIZACAO_URL=https://update.seudominio.com` e rode `sudo systemctl daemon-reload && sudo systemctl restart licenca`.

Sem essa variável, a página abre no mesmo endereço da licença.

**Bots antigos (até a 2.1.2)** continuam se atualizando sozinhos, do jeito antigo, até chegarem a uma versão com o download pelo site. Por isso o endpoint `/api/download` continua no servidor.

**Aviso do Windows:** como o arquivo agora vem pelo navegador, o Chrome/Edge e o SmartScreen podem avisar que o `.exe` "não é baixado com frequência". O cliente precisa escolher "Manter" / "Executar assim mesmo". Publicar um `.zip` com o `.exe` dentro costuma reduzir o aviso do navegador.

O número da versão do próprio bot fica em `APP_VERSION`, no `BOT_SKATE.py`. Lembre de aumentar esse número antes de compilar cada versão nova.

## Backup

Todos os dados ficam no arquivo `licencas.db` e os executáveis publicados na pasta `releases/`, ambos na pasta do servidor. Copie esse arquivo de tempos em tempos.
