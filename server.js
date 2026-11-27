const express = require('express');
const mysql = require('mysql2/promise');
const session = require('express-session');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Ligação ao MySQL (saep_db)
const db = mysql.createPool({
    host: 'localhost',
    user: 'saep_user',
    password: 'saep123',
    database: 'saep_db'
});

// Sessão com tempo de expiração (Critério 3.2 - Peso 3)
app.use(session({
    secret: 'chave_secreta_saep_clinica',
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 30 * 60 * 1000 } // Expira em 30 minutos
}));

// Função auxiliar para criptografar CPF e senha (Critério 5.4 - Peso 3)
function criptografar(texto) {
    return crypto.createHash('sha256').update(String(texto)).digest('hex');
}

// Middleware de proteção de páginas/rotas
function verificarAuth(req, res, next) {
    if (req.session && req.session.usuario) {
        return next();
    }
    if (req.path.startsWith('/api/')) {
        return res.status(401).json({ erro: 'Sessão expirada ou não autenticada.' });
    }
    return res.redirect('/login.html');
}

// Rota raiz redireciona para login
app.get('/', (req, res) => {
    res.redirect('/login.html');
});

// Ficheiros públicos (apenas login.html livre; restantes protegidos)
app.get('/login.html', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get(['/principal.html', '/tutores.html', '/pets.html', '/agendamentos.html'], verificarAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', req.path));
});

// ================= ROTAS DE AUTENTICAÇÃO =================

// Login (Critérios 3.1 e 3.3)
app.post('/api/login', async (req, res) => {
    const { email, senha } = req.body;
    try {
        const [rows] = await db.execute(
            'SELECT id_usuario, nome, email FROM tb_usuarios WHERE email = ? AND senha = ?',
            [email, senha]
        );

        if (rows.length === 0) {
            return res.status(401).json({ erro: 'E-mail ou senha inválidos!' });
        }

        req.session.usuario = rows[0];
        return res.json({ sucesso: true, usuario: rows[0] });
    } catch (err) {
        console.error('ERRO NO LOGIN:', err);
        return res.status(500).json({ erro: 'Erro interno no servidor.' });
    }
});

// Dados do utilizador logado (Critério 4.1)
app.get('/api/usuario-logado', verificarAuth, (req, res) => {
    res.json(req.session.usuario);
});

// Logout / Sair (Critério 4.2)
app.get('/logout', (req, res) => {
    req.session.destroy(() => {
        res.redirect('/login.html');
    });
});

// ================= ROTAS DE TUTORES (CRUD + BUSCA) =================

// Listar e Buscar Tutores (Critérios 5.1 e 5.2)
app.get('/api/tutores', verificarAuth, async (req, res) => {
    const busca = req.query.busca || '';
    try {
        let query = 'SELECT id_tutor, nome, cpf, telefone, email FROM tb_tutores';
        let params = [];
        if (busca.trim() !== '') {
            query += ' WHERE nome LIKE ? OR email LIKE ? OR telefone LIKE ?';
            const termo = `%${busca}%`;
            params = [termo, termo, termo];
        }
        const [rows] = await db.execute(query, params);
        res.json(rows);
    } catch (err) {
        res.status(500).json({ erro: 'Erro ao listar tutores.' });
    }
});

// Inserir Tutor com CPF e Senha criptografados (Critérios 5.3 e 5.4)
app.post('/api/tutores', verificarAuth, async (req, res) => {
    const { nome, cpf, telefone, email, senha } = req.body;
    try {
        const cpfHash = criptografar(cpf);
        const senhaHash = criptografar(senha);
        await db.execute(
            'INSERT INTO tb_tutores (nome, cpf, telefone, email, senha) VALUES (?, ?, ?, ?, ?)',
            [nome, cpfHash, telefone, email, senhaHash]
        );
        res.json({ sucesso: true });
    } catch (err) {
        res.status(500).json({ erro: 'Erro ao cadastrar tutor.' });
    }
});

// Editar Tutor (Critério 5.5)
app.put('/api/tutores/:id', verificarAuth, async (req, res) => {
    const { id } = req.params;
    const { nome, cpf, telefone, email, senha } = req.body;
    try {
        if (cpf && senha) {
            await db.execute(
                'UPDATE tb_tutores SET nome = ?, cpf = ?, telefone = ?, email = ?, senha = ? WHERE id_tutor = ?',
                [nome, criptografar(cpf), telefone, email, criptografar(senha), id]
            );
        } else {
            await db.execute(
                'UPDATE tb_tutores SET nome = ?, telefone = ?, email = ? WHERE id_tutor = ?',
                [nome, telefone, email, id]
            );
        }
        res.json({ sucesso: true });
    } catch (err) {
        res.status(500).json({ erro: 'Erro ao editar tutor.' });
    }
});

// Excluir Tutor (Critério 5.1)
app.delete('/api/tutores/:id', verificarAuth, async (req, res) => {
    try {
        await db.execute('DELETE FROM tb_tutores WHERE id_tutor = ?', [req.params.id]);
        res.json({ sucesso: true });
    } catch (err) {
        res.status(500).json({ erro: 'Erro ao excluir tutor.' });
    }
});

// ================= ROTAS DE PETS =================

// Listar Pets com nome do Tutor
app.get('/api/pets', verificarAuth, async (req, res) => {
    try {
        const [rows] = await db.execute(`
            SELECT p.*, t.nome AS nome_tutor 
            FROM tb_pets p 
            INNER JOIN tb_tutores t ON p.id_tutor = t.id_tutor
        `);
        res.json(rows);
    } catch (err) {
        res.status(500).json({ erro: 'Erro ao listar pets.' });
    }
});

// Inserir Pet associado a um Tutor (Critério 6.1 - Peso 3)
app.post('/api/pets', verificarAuth, async (req, res) => {
    const { nome, especie, raca, idade, id_tutor } = req.body;
    try {
        await db.execute(
            'INSERT INTO tb_pets (nome, especie, raca, idade, id_tutor) VALUES (?, ?, ?, ?, ?)',
            [nome, especie, raca, idade, id_tutor]
        );
        res.json({ sucesso: true });
    } catch (err) {
        res.status(500).json({ erro: 'Erro ao cadastrar pet.' });
    }
});

// ================= ROTAS DE AGENDAMENTOS =================

// Listar Agendamentos ordenados por data com todos os dados de Tutor e Pet (Critério 7.1 - Peso 3)
app.get('/api/agendamentos', verificarAuth, async (req, res) => {
    try {
        const [rows] = await db.execute(`
            SELECT 
                a.id_agendamento,
                DATE_FORMAT(a.data_agendamento, '%Y-%m-%d') AS data_agendamento,
                a.hora_agendamento,
                a.servico,
                t.id_tutor, t.nome AS nome_tutor, t.cpf AS cpf_tutor, t.telefone AS telefone_tutor, t.email AS email_tutor,
                p.id_pet, p.nome AS nome_pet, p.especie, p.raca, p.idade
            FROM tb_agendamentos a
            INNER JOIN tb_tutores t ON a.id_tutor = t.id_tutor
            INNER JOIN tb_pets p ON a.id_pet = p.id_pet
            ORDER BY a.data_agendamento ASC, a.hora_agendamento ASC
        `);
        res.json(rows);
    } catch (err) {
        res.status(500).json({ erro: 'Erro ao listar agendamentos.' });
    }
});

// Atualizar Data do Agendamento (Critério 7.2 - Peso 2)
app.put('/api/agendamentos/:id', verificarAuth, async (req, res) => {
    const { data_agendamento } = req.body;
    try {
        await db.execute(
            'UPDATE tb_agendamentos SET data_agendamento = ? WHERE id_agendamento = ?',
            [data_agendamento, req.params.id]
        );
        res.json({ sucesso: true });
    } catch (err) {
        res.status(500).json({ erro: 'Erro ao atualizar data do agendamento.' });
    }
});

app.listen(3000, () => {
    console.log('Servidor da Clínica Veterinária a correr em http://localhost:3000');
});