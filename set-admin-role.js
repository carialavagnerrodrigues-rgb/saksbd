// set-admin-role.js
// ─────────────────────────────────────────────────────────────
// Promove uma conta JÁ EXISTENTE (criada pelo registo normal do
// site) a administrador, definindo role: 'admin' na base de dados.
//
// Porque isto existe: a antiga rota '/api/auth/admin-especial'
// dava acesso de admin sem palavra-passe, a quem soubesse a
// string "admAnuracheck" — que estava visível no HTML público.
// Foi removida por segurança. Este script é o substituto seguro:
// só funciona localmente, contra a tua própria base de dados, e
// nunca fica exposto como rota HTTP acessível por terceiros.
//
// COMO USAR:
//   1. Regista uma conta normal no site (formulário de registo).
//   2. Corre:  node set-admin-role.js email@exemplo.com
//   3. Faz login normalmente nesse email/password — o backend
//      vai devolver role: "admin" e o front-end já trata isso
//      sozinho (goTo('admin') em vez de goTo('dashboard')).
// ─────────────────────────────────────────────────────────────

require('dotenv').config();
const mongoose = require('mongoose');

const MONGODB_URI = process.env.MONGODB_URI;
const LOCAL_URI    = process.env.MONGODB_LOCAL_URI || 'mongodb://127.0.0.1:27017/anura';

const email = process.argv[2];

if (!email) {
  console.error('\n❌ Uso: node set-admin-role.js email@exemplo.com\n');
  process.exit(1);
}

// Schema mínimo — só os campos necessários para esta operação.
// Não recria o schema completo do server.js de propósito, para
// evitar qualquer risco de divergência (ex.: validações extra)
// afetar um update tão simples e pontual.
const User = mongoose.model('User', new mongoose.Schema({
  nome:  String,
  email: { type: String, lowercase: true },
  role:  { type: String, enum: ['user', 'admin'], default: 'user' }
}, { strict: false })); // strict:false -> não apaga os outros campos do documento ao salvar

async function run() {
  const uri = MONGODB_URI || LOCAL_URI;
  console.log(`\nA ligar à base de dados (${uri.includes('mongodb+srv') ? 'Atlas' : 'local'})...`);

  await mongoose.connect(uri);

  const user = await User.findOne({ email: email.toLowerCase().trim() });

  if (!user) {
    console.error(`\n❌ Nenhuma conta encontrada com o email "${email}".`);
    console.error('   Regista-te primeiro pelo formulário normal do site, depois corre este script.\n');
    await mongoose.disconnect();
    process.exit(1);
  }

  if (user.role === 'admin') {
    console.log(`\nℹ️  "${user.nome}" (${user.email}) já é administrador. Nada a fazer.\n`);
    await mongoose.disconnect();
    process.exit(0);
  }

  user.role = 'admin';
  await user.save();

  console.log(`\n✅ "${user.nome}" (${user.email}) agora é administrador.`);
  console.log('   Faz login normalmente no site com este email e a tua palavra-passe.\n');

  await mongoose.disconnect();
}

run().catch(err => {
  console.error('\n❌ Erro:', err.message, '\n');
  process.exit(1);
});