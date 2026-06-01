const express = require('express');
const mysql   = require('mysql2/promise');
const cors    = require('cors');
const path    = require('path');
const fs      = require('fs');
const crypto  = require('crypto');
const cookie  = require('cookie');

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cors());
app.use(express.static(path.join('/opt/hotspot-api/public')));

// ─── Conexão com o banco ──────────────────────────────────
const db = mysql.createPool({
  host:               'localhost',
  user:               'radius',
  password:           'radius123',
  database:           'radius',
  waitForConnections: true,
  connectionLimit:    10
});

// ─── Auth config ──────────────────────────────────────────
const ADMIN_USER      = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS      = process.env.ADMIN_PASS || 'hotspot123';
const SESSION_MAX_AGE = 8 * 60 * 60 * 1000; // 8 horas

// ─── Sessões em memória ───────────────────────────────────
const sessions = new Map();

function criarSessao() {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { criado: Date.now() });
  return token;
}

function validarSessao(token) {
  if (!token || !sessions.has(token)) return false;
  const s = sessions.get(token);
  if (Date.now() - s.criado > SESSION_MAX_AGE) {
    sessions.delete(token);
    return false;
  }
  return true;
}

// ─── Middleware de autenticação ───────────────────────────
function requireAuth(req, res, next) {
  const cookies = cookie.parse(req.headers.cookie || '');
  if (validarSessao(cookies.hs_session)) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ erro: 'Não autorizado.' });
  return res.redirect('/login');
}

// ─── Validar CPF ──────────────────────────────────────────
function validarCPF(cpf) {
  cpf = cpf.replace(/\D/g, '');
  if (cpf.length !== 11 || /^(\d)\1+$/.test(cpf)) return false;
  let soma = 0;
  for (let i = 0; i < 9; i++) soma += parseInt(cpf[i]) * (10 - i);
  let r = (soma * 10) % 11;
  if (r === 10 || r === 11) r = 0;
  if (r !== parseInt(cpf[9])) return false;
  soma = 0;
  for (let i = 0; i < 10; i++) soma += parseInt(cpf[i]) * (11 - i);
  r = (soma * 10) % 11;
  if (r === 10 || r === 11) r = 0;
  return r === parseInt(cpf[10]);
}

// ─── Limpar MAC ───────────────────────────────────────────
function limparMAC(mac) {
  return mac.replace(/[^a-fA-F0-9]/g, '').toLowerCase();
}

// ─── Liberar acesso no RADIUS ─────────────────────────────
async function liberarNoRadius(mac) {
  const macLimpo = limparMAC(mac);
  await db.execute(`DELETE FROM radcheck WHERE username = ?`, [macLimpo]);
  await db.execute(
    `INSERT INTO radcheck (username, attribute, op, value) VALUES (?, 'Cleartext-Password', ':=', ?)`,
    [macLimpo, macLimpo]
  );
}

// ─── Bloquear no RADIUS ───────────────────────────────────
async function bloquearNoRadius(mac) {
  const macLimpo = limparMAC(mac);
  await db.execute(`DELETE FROM radcheck WHERE username = ?`, [macLimpo]);
  await db.execute(
    `INSERT INTO radcheck (username, attribute, op, value) VALUES (?, 'Auth-Type', ':=', 'Reject')`,
    [macLimpo]
  );
}

// ════════════════════════════════════════════════════════════
// ROTAS DE AUTENTICAÇÃO
// ════════════════════════════════════════════════════════════

app.get('/login', (req, res) => {
  const cookies = cookie.parse(req.headers.cookie || '');
  if (validarSessao(cookies.hs_session)) return res.redirect('/dashboard');
  res.sendFile('/opt/hotspot-api/public/login.html');
});

app.post('/api/admin/login', (req, res) => {
  const { usuario, senha } = req.body;
  if (usuario !== ADMIN_USER || senha !== ADMIN_PASS)
    return res.status(401).json({ erro: 'Usuário ou senha incorretos.' });
  const token = criarSessao();
  res.setHeader('Set-Cookie', cookie.serialize('hs_session', token, {
    httpOnly: true,
    sameSite: 'lax',
    maxAge: SESSION_MAX_AGE / 1000,
    path: '/'
  }));
  res.json({ sucesso: true });
});

app.post('/api/admin/logout', (req, res) => {
  const cookies = cookie.parse(req.headers.cookie || '');
  if (cookies.hs_session) sessions.delete(cookies.hs_session);
  res.setHeader('Set-Cookie', cookie.serialize('hs_session', '', {
    httpOnly: true, sameSite: 'lax', maxAge: 0, path: '/'
  }));
  res.json({ sucesso: true });
});

// ════════════════════════════════════════════════════════════
// ROTAS DO PORTAL (hotspot — públicas)
// ════════════════════════════════════════════════════════════

app.get('/api/verificar', async (req, res) => {
  const { mac } = req.query;
  if (!mac) return res.json({ cadastrado: false });
  const macLimpo = limparMAC(mac);
  const [rows] = await db.execute(
    `SELECT id, nome, bloqueado FROM hotspot_clientes WHERE mac = ?`, [macLimpo]
  );
  if (rows.length > 0) {
    if (rows[0].bloqueado) return res.json({ cadastrado: false, bloqueado: true });
    await liberarNoRadius(macLimpo);
    await db.execute(`UPDATE hotspot_clientes SET ultimo_acesso = NOW() WHERE mac = ?`, [macLimpo]);
    return res.json({ cadastrado: true, nome: rows[0].nome });
  }
  res.json({ cadastrado: false });
});

app.post('/api/cadastrar', async (req, res) => {
  console.log('CADASTRAR recebido:', req.body);
  let { nome, cpf, email, telefone, mac, ip, aceite_lgpd, local_id } = req.body;

  if (!nome || !cpf || !email || !telefone || !mac)
    return res.status(400).json({ erro: 'Todos os campos são obrigatórios.' });

  if (!aceite_lgpd)
    return res.status(400).json({ erro: 'É necessário aceitar os termos de uso e política de privacidade.' });

  if (!validarCPF(cpf))
    return res.status(400).json({ erro: 'CPF inválido.' });

  const cpfLimpo = cpf.replace(/\D/g, '');
  const macLimpo = limparMAC(mac);

  const [existente] = await db.execute(
    `SELECT id, nome, bloqueado FROM hotspot_clientes WHERE cpf = ?`, [cpfLimpo]
  );

  if (existente.length > 0) {
    if (existente[0].bloqueado)
      return res.status(403).json({ erro: 'Acesso bloqueado. Entre em contato com o suporte.' });
    await db.execute(
      `UPDATE hotspot_clientes SET mac = ?, ip = ?, ultimo_acesso = NOW() WHERE cpf = ?`,
      [macLimpo, ip || '', cpfLimpo]
    );
    await liberarNoRadius(macLimpo);
    return res.json({ sucesso: true, novo: false, nome: existente[0].nome });
  }

  await db.execute(
    `INSERT INTO hotspot_clientes (nome, cpf, email, telefone, mac, ip, bloqueado, aceite_lgpd, aceite_em, ultimo_acesso, local_id)
     VALUES (?, ?, ?, ?, ?, ?, 0, 1, NOW(), NOW(), ?)`,
    [nome, cpfLimpo, email, telefone, macLimpo, ip || '', local_id || null]
  );
  await liberarNoRadius(macLimpo);
  return res.json({ sucesso: true, novo: true, nome });
});

app.post('/api/voucher/validar', async (req, res) => {
  try {
    const { codigo, mac, ip } = req.body;
    if (!codigo || !mac) return res.status(400).json({ erro: 'Código e MAC são obrigatórios.' });

    const macLimpo = limparMAC(mac);
    const [rows]   = await db.execute(
      `SELECT * FROM vouchers WHERE codigo = ?`, [codigo.toUpperCase().trim()]
    );

    if (rows.length === 0)
      return res.status(404).json({ erro: 'Voucher não encontrado.' });

    const v = rows[0];
    if (v.usado)
      return res.status(400).json({ erro: 'Este voucher já foi utilizado.' });

    const expira = new Date(Date.now() + v.duracao_min * 60 * 1000);

    await db.execute(
      `UPDATE vouchers SET usado=1, mac_uso=?, ip_uso=?, usado_em=NOW(), expira_em=? WHERE id=?`,
      [macLimpo, ip || '', expira, v.id]
    );

    await liberarNoRadius(macLimpo);

    await db.execute(
      `INSERT INTO radcheck (username, attribute, op, value) VALUES (?, 'Expiration', ':=', ?)`,
      [macLimpo, expira.toLocaleDateString('en-US', { month:'short', day:'2-digit', year:'numeric' }) +
       ' ' + expira.toTimeString().split(' ')[0]]
    );

    res.json({ sucesso: true, duracao: v.duracao_min, descricao: v.descricao, expira });
  } catch (e) {
    console.error('Erro validar voucher:', e);
    res.status(500).json({ erro: 'Erro ao validar voucher.' });
  }
});

// ════════════════════════════════════════════════════════════
// ROTAS DO DASHBOARD (admin — protegidas)
// ════════════════════════════════════════════════════════════

app.use('/api/admin', requireAuth);

app.get('/api/admin/stats', async (req, res) => {
  try {
    const local_id = req.query.local_id ? parseInt(req.query.local_id) : null;
    const w  = local_id ? 'WHERE local_id = ?' : '';
    const w2 = local_id ? 'AND local_id = ?'   : '';
    const p  = local_id ? [local_id] : [];

    const [[total]]      = await db.execute(`SELECT COUNT(*) as v FROM hotspot_clientes ${w}`, p);
    const [[hoje]]       = await db.execute(`SELECT COUNT(*) as v FROM hotspot_clientes WHERE DATE(criado_em) = CURDATE() ${w2}`, p);
    const [[semana]]     = await db.execute(`SELECT COUNT(*) as v FROM hotspot_clientes WHERE criado_em >= DATE_SUB(NOW(), INTERVAL 7 DAY) ${w2}`, p);
    const [[ativos]]     = await db.execute(`SELECT COUNT(*) as v FROM hotspot_clientes WHERE ultimo_acesso >= DATE_SUB(NOW(), INTERVAL 1 HOUR) ${w2}`, p);
    const [[bloqueados]] = await db.execute(`SELECT COUNT(*) as v FROM hotspot_clientes WHERE bloqueado = 1 ${w2}`, p);
    const [porDia]       = await db.execute(`
      SELECT DATE(criado_em) as dia, COUNT(*) as total
      FROM hotspot_clientes
      WHERE criado_em >= DATE_SUB(NOW(), INTERVAL 7 DAY) ${w2}
      GROUP BY DATE(criado_em) ORDER BY dia ASC
    `, p);
    res.json({ total: total.v, hoje: hoje.v, semana: semana.v, ativos: ativos.v, bloqueados: bloqueados.v, porDia });
  } catch (e) {
    console.error('Erro stats:', e);
    res.status(500).json({ erro: 'Erro ao buscar estatísticas.' });
  }
});

app.get('/api/admin/clientes', async (req, res) => {
  try {
    const pagina = parseInt(req.query.pagina) || 1;
    const limite = parseInt(req.query.limite) || 10;
    const busca  = req.query.busca  || '';
    const filtro = req.query.filtro || 'todos';
    const offset = (pagina - 1) * limite;

    let condicoes = [], params = [];

    if (busca) {
      condicoes.push(`(nome LIKE ? OR cpf LIKE ? OR email LIKE ? OR telefone LIKE ?)`);
      const b = `%${busca}%`;
      params.push(b, b, b, b);
    }
    if (filtro === 'bloqueados') condicoes.push(`bloqueado = 1`);
    if (filtro === 'ativos')     condicoes.push(`bloqueado = 0`);

    const local_id = req.query.local_id ? parseInt(req.query.local_id) : null;
    if (local_id) { condicoes.push(`local_id = ?`); params.push(local_id); }

    const where = condicoes.length ? `WHERE ${condicoes.join(' AND ')}` : '';

    const [[{ total }]] = await db.execute(
      `SELECT COUNT(*) as total FROM hotspot_clientes ${where}`, params
    );

    const [clientes] = await db.query(
      `SELECT id, nome, cpf, email, telefone, mac, ip, bloqueado, criado_em, ultimo_acesso
       FROM hotspot_clientes ${where}
       ORDER BY criado_em DESC LIMIT ${Number(limite)} OFFSET ${Number(offset)}`,
      params
    );

    res.json({ clientes, total, pagina, paginas: Math.ceil(total / limite) });
  } catch (e) {
    console.error('Erro clientes:', e);
    res.status(500).json({ erro: 'Erro ao buscar clientes.' });
  }
});

app.get('/api/admin/clientes/:id', async (req, res) => {
  try {
    const [rows] = await db.execute(
      `SELECT * FROM hotspot_clientes WHERE id = ?`, [req.params.id]
    );
    if (rows.length === 0) return res.status(404).json({ erro: 'Cliente não encontrado.' });
    res.json(rows[0]);
  } catch (e) {
    res.status(500).json({ erro: 'Erro ao buscar cliente.' });
  }
});

app.put('/api/admin/clientes/:id', async (req, res) => {
  try {
    let { nome, cpf, email, telefone } = req.body;
    if (!nome || !cpf || !email || !telefone)
      return res.status(400).json({ erro: 'Todos os campos são obrigatórios.' });
    if (!validarCPF(cpf))
      return res.status(400).json({ erro: 'CPF inválido.' });
    const cpfLimpo = cpf.replace(/\D/g, '');
    const [dup] = await db.execute(
      `SELECT id FROM hotspot_clientes WHERE cpf = ? AND id != ?`, [cpfLimpo, req.params.id]
    );
    if (dup.length > 0) return res.status(400).json({ erro: 'CPF já cadastrado para outro cliente.' });
    await db.execute(
      `UPDATE hotspot_clientes SET nome = ?, cpf = ?, email = ?, telefone = ? WHERE id = ?`,
      [nome, cpfLimpo, email, telefone, req.params.id]
    );
    res.json({ sucesso: true });
  } catch (e) {
    console.error('Erro editar:', e);
    res.status(500).json({ erro: 'Erro ao editar cliente.' });
  }
});

app.patch('/api/admin/clientes/:id/bloquear', async (req, res) => {
  try {
    const [rows] = await db.execute(
      `SELECT mac, bloqueado FROM hotspot_clientes WHERE id = ?`, [req.params.id]
    );
    if (rows.length === 0) return res.status(404).json({ erro: 'Cliente não encontrado.' });
    const novoBloqueio = rows[0].bloqueado ? 0 : 1;
    await db.execute(
      `UPDATE hotspot_clientes SET bloqueado = ? WHERE id = ?`, [novoBloqueio, req.params.id]
    );
    if (rows[0].mac) {
      if (novoBloqueio) await bloquearNoRadius(rows[0].mac);
      else await liberarNoRadius(rows[0].mac);
    }
    res.json({ sucesso: true, bloqueado: novoBloqueio === 1 });
  } catch (e) {
    console.error('Erro bloquear:', e);
    res.status(500).json({ erro: 'Erro ao alterar bloqueio.' });
  }
});

app.delete('/api/admin/clientes/:id', async (req, res) => {
  try {
    const [rows] = await db.execute(
      `SELECT mac FROM hotspot_clientes WHERE id = ?`, [req.params.id]
    );
    if (rows.length > 0 && rows[0].mac) {
      await db.execute(`DELETE FROM radcheck WHERE username = ?`, [rows[0].mac]);
    }
    await db.execute(`DELETE FROM hotspot_clientes WHERE id = ?`, [req.params.id]);
    res.json({ sucesso: true });
  } catch (e) {
    console.error('Erro delete:', e);
    res.status(500).json({ erro: 'Erro ao remover cliente.' });
  }
});

app.get('/api/admin/exportar', async (req, res) => {
  try {
    const [clientes] = await db.execute(
      `SELECT nome, cpf, email, telefone, mac, ip, bloqueado, criado_em, ultimo_acesso
       FROM hotspot_clientes ORDER BY criado_em DESC`
    );
    const header = 'Nome,CPF,Email,Telefone,MAC,IP,Bloqueado,Cadastrado em,Último acesso\n';
    const linhas = clientes.map(c =>
      `"${c.nome}","${c.cpf}","${c.email||''}","${c.telefone||''}","${c.mac||''}","${c.ip||''}","${c.bloqueado?'Sim':'Não'}","${c.criado_em}","${c.ultimo_acesso||''}"`
    ).join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename=clientes.csv');
    res.send('﻿' + header + linhas);
  } catch (e) {
    console.error('Erro exportar:', e);
    res.status(500).json({ erro: 'Erro ao exportar.' });
  }
});

app.get('/dashboard', requireAuth, (req, res) => {
  res.sendFile('/opt/hotspot-api/public/dashboard.html');
});

// ════════════════════════════════════════════════════════════
// ROTAS DE VOUCHERS (admin — protegidas pelo app.use acima)
// ════════════════════════════════════════════════════════════

app.post('/api/admin/vouchers/gerar', async (req, res) => {
  try {
    const { quantidade, duracao_min, descricao } = req.body;

    if (!quantidade || !duracao_min || !descricao)
      return res.status(400).json({ erro: 'Preencha todos os campos.' });

    const qtd = Math.min(parseInt(quantidade), 200);
    const gerados = [];

    for (let i = 0; i < qtd; i++) {
      const codigo = gerarCodigo();
      await db.execute(
        `INSERT INTO vouchers (codigo, duracao_min, descricao) VALUES (?, ?, ?)`,
        [codigo, parseInt(duracao_min), descricao]
      );
      gerados.push(codigo);
    }

    res.json({ sucesso: true, gerados, total: gerados.length });
  } catch (e) {
    console.error('Erro gerar vouchers:', e);
    res.status(500).json({ erro: 'Erro ao gerar vouchers.' });
  }
});

app.get('/api/admin/vouchers', async (req, res) => {
  try {
    const pagina = parseInt(req.query.pagina) || 1;
    const limite = parseInt(req.query.limite) || 15;
    const filtro = req.query.filtro || 'todos';
    const offset = (pagina - 1) * limite;

    let where = '';
    if (filtro === 'disponiveis') where = 'WHERE usado = 0';
    if (filtro === 'usados')      where = 'WHERE usado = 1';

    const [[{ total }]] = await db.execute(
      `SELECT COUNT(*) as total FROM vouchers ${where}`
    );
    const [vouchers] = await db.query(
      `SELECT * FROM vouchers ${where} ORDER BY criado_em DESC LIMIT ${limite} OFFSET ${offset}`
    );

    res.json({ vouchers, total, pagina, paginas: Math.ceil(total / limite) });
  } catch (e) {
    console.error('Erro listar vouchers:', e);
    res.status(500).json({ erro: 'Erro ao listar vouchers.' });
  }
});

app.get('/api/admin/vouchers/stats', async (req, res) => {
  try {
    const [[total]]      = await db.execute(`SELECT COUNT(*) as v FROM vouchers`);
    const [[disponiveis]]= await db.execute(`SELECT COUNT(*) as v FROM vouchers WHERE usado = 0`);
    const [[usados]]     = await db.execute(`SELECT COUNT(*) as v FROM vouchers WHERE usado = 1`);
    const [[hoje]]       = await db.execute(`SELECT COUNT(*) as v FROM vouchers WHERE DATE(usado_em) = CURDATE()`);
    res.json({ total: total.v, disponiveis: disponiveis.v, usados: usados.v, hoje: hoje.v });
  } catch (e) {
    res.status(500).json({ erro: 'Erro ao buscar stats.' });
  }
});

app.delete('/api/admin/vouchers/:id', async (req, res) => {
  try {
    const [rows] = await db.execute(`SELECT mac_uso FROM vouchers WHERE id = ?`, [req.params.id]);
    if (rows.length > 0 && rows[0].mac_uso) {
      await db.execute(`DELETE FROM radcheck WHERE username = ?`, [rows[0].mac_uso]);
    }
    await db.execute(`DELETE FROM vouchers WHERE id = ?`, [req.params.id]);
    res.json({ sucesso: true });
  } catch (e) {
    res.status(500).json({ erro: 'Erro ao deletar voucher.' });
  }
});

app.get('/api/admin/vouchers/exportar', async (req, res) => {
  try {
    const filtro = req.query.filtro || 'disponiveis';
    const where  = filtro === 'disponiveis' ? 'WHERE usado = 0' : '';
    const [rows] = await db.execute(`SELECT * FROM vouchers ${where} ORDER BY criado_em DESC`);
    const header = 'Código,Duração,Descrição,Usado,MAC,Criado em,Usado em\n';
    const linhas = rows.map(v =>
      `"${v.codigo}","${fmtDuracao(v.duracao_min)}","${v.descricao}","${v.usado?'Sim':'Não'}","${v.mac_uso||''}","${v.criado_em}","${v.usado_em||''}"`
    ).join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename=vouchers.csv');
    res.send('﻿' + header + linhas);
  } catch (e) {
    res.status(500).json({ erro: 'Erro ao exportar.' });
  }
});

app.get('/vouchers', requireAuth, (req, res) => {
  const publicPath = '/opt/hotspot-api/public/vouchers.html';
  const fallback   = '/tmp/hotspot-api/vouchers.html';
  const toSend = fs.existsSync(publicPath) ? publicPath : fallback;
  if (!fs.existsSync(toSend)) return res.status(404).send('Vouchers page não encontrada.');
  res.sendFile(toSend);
});


// ════════════════════════════════════════════════════════════
// ROTAS DE SESSÕES (admin — protegidas)
// ════════════════════════════════════════════════════════════

app.get('/api/admin/sessoes/stats', async (req, res) => {
  try {
    const [[hoje]]   = await db.execute(`SELECT COUNT(*) as v FROM radacct WHERE DATE(acctstarttime) = CURDATE()`);
    const [[ativas]] = await db.execute(`SELECT COUNT(*) as v FROM radacct WHERE acctstoptime IS NULL`);
    const [[dados]]  = await db.execute(`SELECT COALESCE(SUM(acctinputoctets + acctoutputoctets), 0) as v FROM radacct WHERE DATE(acctstarttime) = CURDATE()`);
    const [[unicos]] = await db.execute(`SELECT COUNT(DISTINCT username) as v FROM radacct WHERE DATE(acctstarttime) = CURDATE()`);
    res.json({ hoje: hoje.v, ativas: ativas.v, dados: dados.v, unicos: unicos.v });
  } catch (e) {
    res.status(500).json({ erro: 'Erro ao buscar stats.' });
  }
});

app.get('/api/admin/sessoes', async (req, res) => {
  try {
    const pagina = parseInt(req.query.pagina) || 1;
    const limite = parseInt(req.query.limite) || 15;
    const filtro = req.query.filtro || 'todos';
    const offset = (pagina - 1) * limite;

    let where = '';
    if (filtro === 'ativas') where = 'WHERE a.acctstoptime IS NULL';
    if (filtro === 'hoje')   where = 'WHERE DATE(a.acctstarttime) = CURDATE()';

    const [[{ total }]] = await db.execute(
      `SELECT COUNT(*) as total FROM radacct a ${where}`
    );
    const [sessoes] = await db.query(
      `SELECT a.radacctid, a.username, a.acctstarttime, a.acctstoptime,
              a.acctsessiontime, a.acctinputoctets, a.acctoutputoctets,
              a.framedipaddress, a.acctterminatecause, c.nome
       FROM radacct a
       LEFT JOIN hotspot_clientes c ON c.mac = a.username
       ${where}
       ORDER BY a.acctstarttime DESC
       LIMIT ${Number(limite)} OFFSET ${Number(offset)}`
    );
    res.json({ sessoes, total, pagina, paginas: Math.ceil(total / limite) });
  } catch (e) {
    console.error('Erro sessoes:', e);
    res.status(500).json({ erro: 'Erro ao buscar sessões.' });
  }
});

app.get('/api/admin/sessoes/exportar', async (req, res) => {
  try {
    const filtro = req.query.filtro || 'todos';
    let where = '';
    if (filtro === 'hoje') where = 'WHERE DATE(a.acctstarttime) = CURDATE()';
    const [rows] = await db.execute(
      `SELECT a.username, c.nome, a.framedipaddress, a.acctstarttime,
              a.acctstoptime, a.acctsessiontime, a.acctinputoctets,
              a.acctoutputoctets, a.acctterminatecause
       FROM radacct a
       LEFT JOIN hotspot_clientes c ON c.mac = a.username
       ${where}
       ORDER BY a.acctstarttime DESC`
    );
    const header = 'MAC,Nome,IP,Início,Fim,Duração(s),Download(bytes),Upload(bytes),Causa\n';
    const linhas = rows.map(r =>
      `"${r.username}","${r.nome||''}","${r.framedipaddress||''}","${r.acctstarttime||''}","${r.acctstoptime||''}","${r.acctsessiontime||0}","${r.acctinputoctets||0}","${r.acctoutputoctets||0}","${r.acctterminatecause||''}"`
    ).join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename=sessoes.csv');
    res.send('﻿' + header + linhas);
  } catch (e) {
    res.status(500).json({ erro: 'Erro ao exportar.' });
  }
});

app.get('/sessoes', requireAuth, (req, res) => {
  res.sendFile('/opt/hotspot-api/public/sessoes.html');
});


// ════════════════════════════════════════════════════════════
// ROTAS DE LOCAIS (admin)
// ════════════════════════════════════════════════════════════

app.get('/api/admin/locais', async (req, res) => {
  try {
    const [locais] = await db.execute(`
      SELECT l.*,
        COUNT(DISTINCT c.id) as total_clientes,
        COUNT(DISTINCT CASE WHEN c.ultimo_acesso >= DATE_SUB(NOW(), INTERVAL 1 HOUR) THEN c.id END) as ativos,
        COUNT(DISTINCT CASE WHEN c.bloqueado = 1 THEN c.id END) as bloqueados
      FROM locais l
      LEFT JOIN hotspot_clientes c ON c.local_id = l.id
      GROUP BY l.id
      ORDER BY l.nome ASC
    `);
    res.json({ locais });
  } catch(e) {
    console.error('Erro locais:', e);
    res.status(500).json({ erro: 'Erro ao buscar locais.' });
  }
});

app.post('/api/admin/locais', async (req, res) => {
  try {
    const { nome, descricao, endereco } = req.body;
    if (!nome) return res.status(400).json({ erro: 'Nome é obrigatório.' });
    const [r] = await db.execute(
      `INSERT INTO locais (nome, descricao, endereco) VALUES (?, ?, ?)`,
      [nome, descricao || '', endereco || '']
    );
    res.json({ sucesso: true, id: r.insertId });
  } catch(e) {
    res.status(500).json({ erro: 'Erro ao criar local.' });
  }
});

app.put('/api/admin/locais/:id', async (req, res) => {
  try {
    const { nome, descricao, endereco, ativo } = req.body;
    if (!nome) return res.status(400).json({ erro: 'Nome é obrigatório.' });
    await db.execute(
      `UPDATE locais SET nome=?, descricao=?, endereco=?, ativo=? WHERE id=?`,
      [nome, descricao || '', endereco || '', ativo !== undefined ? ativo : 1, req.params.id]
    );
    res.json({ sucesso: true });
  } catch(e) {
    res.status(500).json({ erro: 'Erro ao atualizar local.' });
  }
});

app.delete('/api/admin/locais/:id', async (req, res) => {
  try {
    const [[{ total }]] = await db.execute(
      `SELECT COUNT(*) as total FROM hotspot_clientes WHERE local_id = ?`, [req.params.id]
    );
    if (total > 0)
      return res.status(400).json({ erro: `Este local possui ${total} cliente(s) vinculado(s). Reatribua-os primeiro.` });
    await db.execute(`DELETE FROM locais WHERE id=?`, [req.params.id]);
    res.json({ sucesso: true });
  } catch(e) {
    res.status(500).json({ erro: 'Erro ao remover local.' });
  }
});

app.get('/locais', requireAuth, (req, res) => {
  res.sendFile('/opt/hotspot-api/public/locais.html');
});

// ─── Helpers ──────────────────────────────────────────────
function gerarCodigo() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let codigo  = '';
  for (let i = 0; i < 10; i++) {
    if (i === 5) codigo += '-';
    codigo += chars[Math.floor(Math.random() * chars.length)];
  }
  return codigo;
}

function fmtDuracao(min) {
  if (min < 60)          return `${min} minutos`;
  if (min < 1440)        return `${min/60} hora${min/60>1?'s':''}`;
  if (min < 10080)       return `${min/1440} dia${min/1440>1?'s':''}`;
  return `${min/10080} semana${min/10080>1?'s':''}`;
}

app.listen(3000, '0.0.0.0', () => {
  console.log('✅ API HotSpot rodando na porta 3000');
  console.log(`👤 Admin: ${ADMIN_USER} / ${ADMIN_PASS}`);
});
