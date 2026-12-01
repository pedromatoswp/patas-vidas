PRAGMA foreign_keys = ON;

DROP TABLE IF EXISTS agendamentos;
DROP TABLE IF EXISTS pets;
DROP TABLE IF EXISTS tutores;
DROP TABLE IF EXISTS usuarios;

CREATE TABLE usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    usuario TEXT NOT NULL UNIQUE,
    senha_hash TEXT NOT NULL
);

CREATE TABLE tutores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    cpf TEXT NOT NULL UNIQUE,
    telefone TEXT NOT NULL,
    email TEXT
);

CREATE TABLE pets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    especie TEXT NOT NULL,
    raca TEXT,
    idade INTEGER,
    tutor_id INTEGER NOT NULL,
    FOREIGN KEY (tutor_id) REFERENCES tutores(id)
);

CREATE TABLE agendamentos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    data TEXT NOT NULL,
    motivo TEXT NOT NULL,
    tutor_id INTEGER NOT NULL,
    pet_id INTEGER NOT NULL,
    FOREIGN KEY (tutor_id) REFERENCES tutores(id),
    FOREIGN KEY (pet_id) REFERENCES pets(id)
);

-- Senhas (PBKDF2-HMAC-SHA256, 180000 iterações, formato salt$hash):
-- admin / Admin123!
-- recepcao / Recepcao123!
-- vet / Vet123!
INSERT INTO usuarios (nome, usuario, senha_hash) VALUES
('Administrador', 'admin', '6c449c206bd85860920d7ec926ba6d7b$a993397a97f06a95227d5e840aa9e1e422bc74e8848117aae15fa59f54721bc5'),
('Recepção', 'recepcao', '75952a3683400ed80a1e086bf8a0b735$9f8bbffa649e3133519b8ed9c1e4838fa1704009fd1815e2faa46a143a2876d8'),
('Veterinário', 'vet', '2b141978befed1b54d21c3033f157aff$ea0a0f33db2b4e9049d5687c12c4976ad90c63e5aa13426873cc1371987a1a69');

-- CPFs fictícios criptografados com Fernet (chave em cpf.key): 00000000001, 00000000002 e 00000000003
INSERT INTO tutores (nome, cpf, telefone, email) VALUES
('Ana Souza', 'gAAAAABrDtEqOBxC2d27fziA2obJMvGYSMIsm_we6XUORdLaom4Fzx9FQaVVnfPk9r5OnZHKGOIiQwW9gK3rqemze3JeUmU1GQ==', '(11) 90000-0001', 'ana@example.com'),
('Bruno Lima', 'gAAAAABrDtEqonPXtpg7yVRm0suxCUovnfpooQ5Skk2sRy-zS_3K_8R2FaVLjJWNHmCut6JkKIc6abL44pCOnr3F6gVfRF-7kQ==', '(11) 90000-0002', 'bruno@example.com'),
('Carla Mendes', 'gAAAAABrDtEq2o3nIjX_BnocD5v-rWBzSwh7KPN6HQnXwYW6GUc8Lu9kERuTv1Fgz85wmNdi3eFLYpeajPgiugwZAE45BUnNPQ==', '(11) 90000-0003', 'carla@example.com');

INSERT INTO pets (nome, especie, raca, idade, tutor_id) VALUES
('Luna', 'Cão', 'SRD', 4, 1),
('Mimi', 'Gato', 'Persa', 2, 2),
('Thor', 'Cão', 'Golden Retriever', 5, 3);

INSERT INTO agendamentos (data, motivo, tutor_id, pet_id) VALUES
('2026-12-02T09:00', 'Consulta de rotina', 1, 1),
('2026-12-03T14:30', 'Vacinação', 2, 2),
('2026-12-04T10:00', 'Retorno', 3, 3);
