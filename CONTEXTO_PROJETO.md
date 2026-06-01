# 📶 HotSpot Manager — Contexto do Projeto

## Visão Geral
Sistema de HotSpot gerenciado similar ao WiFeed (wifeed.com.br), desenvolvido para
RouterBoard MikroTik com autenticação via FreeRADIUS + MySQL, portal de cadastro
customizado e dashboard administrativo web.

---

## Stack Tecnológica

| Componente       | Tecnologia                        |
|------------------|-----------------------------------|
| Roteador         | MikroTik RouterBoard (RouterOS)   |
| Autenticação     | FreeRADIUS 3.2.5                  |
| Banco de dados   | MySQL 8.0                         |
| Backend/API      | Node.js + Express                 |
| Frontend         | HTML/CSS/JS puro (sem framework)  |
| Process manager  | PM2                               |
| SO do servidor   | Ubuntu (servidor físico)          |

---

## Infraestrutura de Rede

```
IP do MikroTik (LAN):    192.168.88.1
IP do Servidor (API):    192.168.88.254
Rede do HotSpot:         192.168.20.0/24
Porta da API:            3000
Autenticação RADIUS:     PAP (http-pap)
Portas RADIUS:           1812 (auth), 1813 (accounting)
```

---

## Estrutura de Arquivos no Servidor

```
/opt/hotspot-api/
├── index.js                  ← API principal (Node.js/Express)
├── package.json
├── node_modules/
└── public/
    ├── dashboard.html        ← Dashboard administrativo
    ├── vouchers.html         ← Gestão de vouchers
    └── (login.html fica no MikroTik, não aqui)

/etc/freeradius/3.0/
├── radiusd.conf
├── clients.conf              ← MikroTik cadastrado como cliente RADIUS
├── mods-available/sql        ← Módulo SQL configurado (MySQL)
├── mods-enabled/sql          ← Symlink ativo
└── sites-available/default   ← SQL antes do files no authorize

MikroTik — arquivos do HotSpot (upload via Winbox/FTP):
/hotspot/
└── login.html                ← Portal de cadastro customizado
```

---

## Banco de Dados MySQL

**Banco:** `radius`
**Usuário:** `radius`
**Senha:** `radius123`

### Tabelas do FreeRADIUS (schema padrão)
- `radcheck`      — credenciais dos usuários (username = MAC do dispositivo)
- `radreply`      — atributos de resposta
- `radusergroup`  — grupos de usuários
- `radpostauth`   — log de autenticações

### Tabelas customizadas

```sql
-- Clientes cadastrados no portal
CREATE TABLE hotspot_clientes (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    nome           VARCHAR(100) NOT NULL,
    cpf            VARCHAR(14)  NOT NULL UNIQUE,
    email          VARCHAR(100),
    telefone       VARCHAR(20),
    mac            VARCHAR(17),
    ip             VARCHAR(15),
    bloqueado      TINYINT(1)   DEFAULT 0,
    criado_em      DATETIME     DEFAULT CURRENT_TIMESTAMP,
    ultimo_acesso  DATETIME
);

-- Vouchers de acesso temporário
CREATE TABLE vouchers (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    codigo       VARCHAR(20)  NOT NULL UNIQUE,
    duracao_min  INT          NOT NULL,
    descricao    VARCHAR(50)  NOT NULL,
    usado        TINYINT(1)   DEFAULT 0,
    mac_uso      VARCHAR(17)  DEFAULT NULL,
    ip_uso       VARCHAR(15)  DEFAULT NULL,
    criado_em    DATETIME     DEFAULT CURRENT_TIMESTAMP,
    usado_em     DATETIME     DEFAULT NULL,
    expira_em    DATETIME     DEFAULT NULL
);
```

---

## Lógica de Autenticação

### Fluxo do portal de cadastro (login.html no MikroTik)
```
1. Usuário conecta no Wi-Fi
2. MikroTik redireciona para login.html
3. JS chama GET /api/verificar?mac=XX:XX:XX
4a. MAC já cadastrado → libera no RADIUS → login automático
4b. MAC novo → exibe formulário (Nome, CPF, Email, Telefone)
5. Submit chama POST /api/cadastrar
6. API valida CPF, salva em hotspot_clientes
7. API cria usuário no radcheck (username=MAC, password=MAC)
8. Portal submete form oculto para $(link-login-only) do MikroTik
9. MikroTik autentica via RADIUS → libera internet
```

### Lógica de bloqueio
- Bloquear: insere `Auth-Type = Reject` no radcheck
- Desbloquear: substitui por `Cleartext-Password = MAC`

### Vouchers
- Código formato: `XXXXX-XXXXX` (ex: `ABCD5-EFG67`)
- Geração em lote (máx 200 por vez)
- Uso único por dispositivo (MAC)
- Duração configurável: 30min até 30 dias
- Após uso: registra MAC, IP, data e expiração

---

## API — Rotas Implementadas

### Portal (público)
| Método | Rota                  | Descrição                          |
|--------|-----------------------|------------------------------------|
| GET    | /api/verificar        | Verifica se MAC já está cadastrado |
| POST   | /api/cadastrar        | Cadastra novo cliente              |
| POST   | /api/voucher/validar  | Valida e consome voucher           |

### Admin (dashboard)
| Método | Rota                              | Descrição                    |
|--------|-----------------------------------|------------------------------|
| GET    | /api/admin/stats                  | Estatísticas gerais          |
| GET    | /api/admin/clientes               | Lista clientes (paginado)    |
| GET    | /api/admin/clientes/:id           | Busca cliente por ID         |
| PUT    | /api/admin/clientes/:id           | Edita cliente                |
| PATCH  | /api/admin/clientes/:id/bloquear  | Bloqueia/desbloqueia         |
| DELETE | /api/admin/clientes/:id           | Remove cliente               |
| GET    | /api/admin/exportar               | Exporta CSV de clientes      |
| GET    | /api/admin/vouchers               | Lista vouchers (paginado)    |
| GET    | /api/admin/vouchers/stats         | Stats de vouchers            |
| GET    | /api/admin/vouchers/:id           | Busca voucher por ID         |
| POST   | /api/admin/vouchers/gerar         | Gera lote de vouchers        |
| DELETE | /api/admin/vouchers/:id           | Remove voucher               |
| GET    | /api/admin/vouchers/exportar      | Exporta CSV de vouchers      |

### Páginas servidas
| Rota        | Arquivo                              |
|-------------|--------------------------------------|
| /dashboard  | /opt/hotspot-api/public/dashboard.html |
| /vouchers   | /opt/hotspot-api/public/vouchers.html  |

---

## Comandos Úteis

```bash
# Iniciar API
cd /opt/hotspot-api && node index.js

# PM2
pm2 start /opt/hotspot-api/index.js --name hotspot-api
pm2 restart hotspot-api
pm2 logs hotspot-api

# FreeRADIUS
sudo systemctl restart freeradius
sudo freeradius -X                         # modo debug

# MySQL
mysql -u radius -p radius                  # acessar banco
mysql -u radius -p radius -e "SELECT * FROM hotspot_clientes ORDER BY criado_em DESC LIMIT 10;"
mysql -u radius -p radius -e "SELECT * FROM radcheck ORDER BY id DESC LIMIT 10;"
mysql -u radius -p radius -e "SELECT * FROM vouchers ORDER BY criado_em DESC LIMIT 10;"

# Testar API
curl http://localhost:3000/api/admin/stats
curl http://localhost:3000/api/admin/clientes
curl http://localhost:3000/api/admin/vouchers

# Gerar vouchers de teste
curl -X POST http://localhost:3000/api/admin/vouchers/gerar \
  -H "Content-Type: application/json" \
  -d '{"quantidade":5,"duracao_min":60,"descricao":"Teste"}'
```

---

## Funcionalidades Implementadas ✅

- [x] MikroTik HotSpot configurado com PAP
- [x] FreeRADIUS 3.2.5 integrado ao MySQL
- [x] Portal de cadastro customizado (login.html no MikroTik)
  - [x] Validação de CPF (algoritmo completo)
  - [x] Validação de e-mail e telefone
  - [x] Máscara de CPF e telefone
  - [x] Verificação de MAC já cadastrado (login direto)
  - [x] CPF já cadastrado → atualiza MAC → libera acesso
  - [x] Login automático via form oculto após cadastro
- [x] API Node.js/Express completa
- [x] Dashboard administrativo
  - [x] Cards de estatísticas com animação
  - [x] Gráfico de barras (cadastros 7 dias)
  - [x] Tabela de clientes com paginação
  - [x] Busca em tempo real
  - [x] Filtros (todos / ativos / bloqueados)
  - [x] Visualizar detalhes do cliente
  - [x] Editar dados do cliente
  - [x] Bloquear / desbloquear acesso
  - [x] Excluir cliente
  - [x] Exportar CSV
- [x] Sistema de Vouchers
  - [x] Geração em lote (1 a 200)
  - [x] Duração configurável (30min a 30 dias)
  - [x] Uso único por dispositivo
  - [x] Interface de gestão completa
  - [x] Exportar vouchers disponíveis em CSV

---

## Próximas Funcionalidades (backlog)

- [ ] Login/senha para proteger o dashboard
- [ ] Página de boas-vindas pós-login (alogin.html no MikroTik)
- [ ] Relatório de sessões e acessos
- [ ] Autenticação por WhatsApp/SMS (OTP)
- [ ] Gestão multi-local (vários hotspots)
- [ ] Notificações por e-mail
- [ ] Limite de banda por perfil
- [ ] Conformidade LGPD (termo de aceite com timestamp)

---

## Observações Importantes

1. **LIMIT/OFFSET no mysql2**: usar `db.query()` com interpolação direta
   em vez de `db.execute()` com `?` para LIMIT e OFFSET (bug do driver).

2. **Autenticação CHAP vs PAP**: O MikroTik foi configurado para `http-pap`
   porque CHAP exige senha em texto plano E não funcionava com MAC como senha.

3. **BlastRADIUS**: Adicionar `require_message_authenticator = true`
   no `clients.conf` para o cliente mikrotik-hotspot.

4. **Variáveis do MikroTik no HTML**: `$(mac)`, `$(ip)`, `$(link-login-only)`,
   `$(link-orig)` são injetadas pelo RouterOS no template HTML.

5. **Bypass do servidor**: O IP 192.168.88.254 está em `/ip hotspot ip-binding`
   com `type=bypassed` para acesso sem autenticação.
