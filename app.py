from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3, os, hashlib, secrets, time
from datetime import date, datetime, timedelta
from cryptography.fernet import Fernet
from functools import wraps

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "clinica.db")
KEY_PATH = os.path.join(APP_DIR, "cpf.key")
SECRET_PATH = os.path.join(APP_DIR, "secret.key")
SESSION_MINUTES = 15

if not os.path.exists(KEY_PATH):
    with open(KEY_PATH, "wb") as key_file:
        key_file.write(Fernet.generate_key())
with open(KEY_PATH, "rb") as key_file:
    CPF_CIPHER = Fernet(key_file.read())

if not os.path.exists(SECRET_PATH):
    with open(SECRET_PATH, "wb") as secret_file:
        secret_file.write(secrets.token_hex(32).encode())
with open(SECRET_PATH, "rb") as secret_file:
    FLASK_SECRET = secret_file.read().decode().strip()


def encrypt_cpf(value):
    return CPF_CIPHER.encrypt(value.encode()).decode()


def decrypt_cpf(value):
    try:
        return CPF_CIPHER.decrypt(value.encode()).decode()
    except Exception:
        return value


def normalize_cpf(value):
    return "".join(ch for ch in (value or "") if ch.isdigit())


def formatar_data(value, formato="%d/%m/%Y às %H:%M"):
    try:
        return datetime.fromisoformat(value).strftime(formato)
    except (TypeError, ValueError):
        return value or ""


app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", FLASK_SECRET)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=SESSION_MINUTES)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.jinja_env.filters["data_br"] = formatar_data


@app.context_processor
def inject_now():
    return {"now": datetime.now}


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 180000).hex()
    return salt + "$" + digest


def check_password(password, stored):
    try:
        salt, digest = stored.split("$", 1)
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 180000).hex() == digest
    except Exception:
        return False


def cpf_duplicado(con, cpf, exclude_id=None):
    alvo = normalize_cpf(cpf)
    if not alvo:
        return False
    for row in con.execute("SELECT id, cpf FROM tutores"):
        if exclude_id is not None and row["id"] == exclude_id:
            continue
        if normalize_cpf(decrypt_cpf(row["cpf"])) == alvo:
            return True
    return False


def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            usuario TEXT NOT NULL UNIQUE,
            senha_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tutores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            cpf TEXT NOT NULL UNIQUE,
            telefone TEXT NOT NULL,
            email TEXT
        );
        CREATE TABLE IF NOT EXISTS pets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            especie TEXT NOT NULL,
            raca TEXT,
            idade INTEGER,
            tutor_id INTEGER NOT NULL,
            FOREIGN KEY(tutor_id) REFERENCES tutores(id)
        );
        CREATE TABLE IF NOT EXISTS agendamentos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            data TEXT NOT NULL,
            motivo TEXT NOT NULL,
            tutor_id INTEGER NOT NULL,
            pet_id INTEGER NOT NULL,
            FOREIGN KEY(tutor_id) REFERENCES tutores(id),
            FOREIGN KEY(pet_id) REFERENCES pets(id)
        );
        """)
        if con.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0] == 0:
            con.executemany("INSERT INTO usuarios(nome,usuario,senha_hash) VALUES(?,?,?)", [
                ("Administrador", "admin", hash_password("Admin123!")),
                ("Recepção", "recepcao", hash_password("Recepcao123!")),
                ("Veterinário", "vet", hash_password("Vet123!")),
            ])
        if con.execute("SELECT COUNT(*) FROM tutores").fetchone()[0] == 0:
            con.executemany("INSERT INTO tutores(nome,cpf,telefone,email) VALUES(?,?,?,?)", [
                ("Ana Souza", encrypt_cpf("00000000001"), "(11) 90000-0001", "ana@example.com"),
                ("Bruno Lima", encrypt_cpf("00000000002"), "(11) 90000-0002", "bruno@example.com"),
                ("Carla Mendes", encrypt_cpf("00000000003"), "(11) 90000-0003", "carla@example.com"),
            ])
        if con.execute("SELECT COUNT(*) FROM pets").fetchone()[0] == 0:
            con.executemany("INSERT INTO pets(nome,especie,raca,idade,tutor_id) VALUES(?,?,?,?,?)", [
                ("Luna", "Cão", "SRD", 4, 1),
                ("Mimi", "Gato", "Persa", 2, 2),
                ("Thor", "Cão", "Golden Retriever", 5, 3),
            ])
        if con.execute("SELECT COUNT(*) FROM agendamentos").fetchone()[0] == 0:
            con.executemany("INSERT INTO agendamentos(data,motivo,tutor_id,pet_id) VALUES(?,?,?,?)", [
                ("2026-12-02T09:00", "Consulta de rotina", 1, 1),
                ("2026-12-03T14:30", "Vacinação", 2, 2),
                ("2026-12-04T10:00", "Retorno", 3, 3),
            ])


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "usuario_id" not in session:
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


@app.before_request
def proteger_sessao():
    if request.endpoint in (None, "login", "static"):
        return
    if "usuario_id" not in session:
        if request.endpoint == "logout":
            return
        flash("Faça login para acessar o sistema.")
        return redirect(url_for("login"))
    agora = time.time()
    ultimo = session.get("last_activity")
    if ultimo is not None and (agora - ultimo) > SESSION_MINUTES * 60:
        session.clear()
        flash("Sessão expirada após 15 minutos. Faça login novamente.")
        return redirect(url_for("login"))
    session.permanent = True
    session["last_activity"] = agora
    session.modified = True


@app.route("/", methods=["GET", "POST"])
def login():
    if "usuario_id" in session:
        return redirect(url_for("home"))
    if request.method == "POST":
        usuario = request.form.get("usuario", "").strip()
        senha = request.form.get("senha", "")
        with db() as con:
            user = con.execute("SELECT * FROM usuarios WHERE usuario=?", (usuario,)).fetchone()
        if user and check_password(senha, user["senha_hash"]):
            session.clear()
            session.permanent = True
            session["usuario_id"] = user["id"]
            session["nome"] = user["nome"]
            session["last_activity"] = time.time()
            return redirect(url_for("home"))
        flash("Usuário ou senha inválidos.")
    return render_template("login.html")


@app.route("/home")
@login_required
def home():
    hoje = date.today().isoformat()
    with db() as con:
        counts = {
            "tutores": con.execute("SELECT COUNT(*) FROM tutores").fetchone()[0],
            "pets": con.execute("SELECT COUNT(*) FROM pets").fetchone()[0],
            "hoje": con.execute("SELECT COUNT(*) FROM agendamentos WHERE date(data)=?", (hoje,)).fetchone()[0],
            "proximos": con.execute("SELECT COUNT(*) FROM agendamentos WHERE date(data)>=?", (hoje,)).fetchone()[0],
        }
        proximos = con.execute("""
            SELECT a.id, a.data, a.motivo, t.nome AS tutor_nome, p.nome AS pet_nome
            FROM agendamentos a
            JOIN tutores t ON t.id=a.tutor_id
            JOIN pets p ON p.id=a.pet_id
            WHERE datetime(REPLACE(a.data, 'T', ' ')) >= datetime(? || ' 00:00')
            ORDER BY a.data
            LIMIT 6
        """, (hoje,)).fetchall()
        historico = con.execute("""
            SELECT date(data) AS dia, COUNT(*) AS total
            FROM agendamentos
            WHERE date(data) BETWEEN ? AND ?
            GROUP BY date(data)
        """, ((date.today() - timedelta(days=6)).isoformat(), hoje)).fetchall()
        dias = {row["dia"]: row["total"] for row in historico}
        grafico = [
            {"data": (date.today() - timedelta(days=i)).isoformat(), "total": dias.get((date.today() - timedelta(days=i)).isoformat(), 0)}
            for i in range(6, -1, -1)
        ]
        anteriores_sem_status = con.execute(
            "SELECT COUNT(*) FROM agendamentos WHERE date(data) < ?", (hoje,)
        ).fetchone()[0]
    return render_template(
        "home.html", counts=counts, proximos=proximos, grafico=grafico,
        max_grafico=max([dia["total"] for dia in grafico] + [1]),
        anteriores_sem_status=anteriores_sem_status,
    )


@app.route("/tutores", methods=["GET", "POST"])
@login_required
def tutores():
    with db() as con:
        if request.method == "POST":
            nome = request.form.get("nome", "").strip()
            cpf = request.form.get("cpf", "").strip()
            telefone = request.form.get("telefone", "").strip()
            email = request.form.get("email", "").strip()
            if not nome or not cpf or not telefone:
                flash("Preencha nome, CPF e telefone.", "error")
            elif len(normalize_cpf(cpf)) != 11:
                flash("Informe um CPF com 11 dígitos.", "error")
            elif email and "@" not in email:
                flash("Informe um e-mail válido.", "error")
            elif cpf_duplicado(con, cpf):
                flash("CPF já cadastrado.", "error")
            else:
                try:
                    con.execute(
                        "INSERT INTO tutores(nome,cpf,telefone,email) VALUES(?,?,?,?)",
                        (nome, encrypt_cpf(normalize_cpf(cpf) or cpf), telefone, email),
                    )
                    flash("Tutor cadastrado com sucesso.", "success")
                except sqlite3.IntegrityError:
                    flash("CPF já cadastrado.", "error")
        busca = request.args.get("q", "").strip().lower()
        rows = [dict(row) for row in con.execute("""
            SELECT t.*, COUNT(p.id) AS quantidade_pets
            FROM tutores t LEFT JOIN pets p ON p.tutor_id=t.id
            GROUP BY t.id ORDER BY t.nome
        """)]
        for row in rows:
            row["cpf"] = decrypt_cpf(row["cpf"])
        if busca:
            rows = [
                row for row in rows
                if busca in (row["nome"] or "").lower()
                or busca in (row["cpf"] or "").lower()
                or busca in (row["telefone"] or "").lower()
                or busca in (row.get("email") or "").lower()
            ]
    return render_template("tutores.html", tutores=rows, busca=request.args.get("q", "").strip())


@app.route("/tutores/<int:id>/editar", methods=["GET", "POST"])
@login_required
def editar_tutor(id):
    with db() as con:
        tutor = con.execute("SELECT * FROM tutores WHERE id=?", (id,)).fetchone()
        if not tutor:
            flash("Tutor não encontrado.")
            return redirect(url_for("tutores"))
        if request.method == "POST":
            nome = request.form.get("nome", "").strip()
            telefone = request.form.get("telefone", "").strip()
            email = request.form.get("email", "").strip()
            if not nome or not telefone:
                flash("Preencha nome e telefone.", "error")
            elif email and "@" not in email:
                flash("Informe um e-mail válido.", "error")
            else:
                con.execute(
                    "UPDATE tutores SET nome=?, telefone=?, email=? WHERE id=?",
                    (nome, telefone, email, id),
                )
                flash("Dados do tutor atualizados.", "success")
                return redirect(url_for("tutores"))
    return render_template("editar_tutor.html", tutor=tutor)


@app.post("/tutores/<int:id>/excluir")
@login_required
def excluir_tutor(id):
    with db() as con:
        try:
            cursor = con.execute("DELETE FROM tutores WHERE id=?", (id,))
            if cursor.rowcount == 0:
                flash("Tutor não encontrado.", "error")
            else:
                flash("Tutor excluído com sucesso.", "success")
        except sqlite3.IntegrityError:
            flash("Este tutor possui pets ou agendamentos vinculados e não pode ser excluído.", "error")
    return redirect(url_for("tutores"))


@app.route("/pets", methods=["GET", "POST"])
@login_required
def pets():
    with db() as con:
        tutores_lista = con.execute("SELECT id,nome FROM tutores ORDER BY nome").fetchall()
        if request.method == "POST":
            try:
                tutor_id = int(request.form.get("tutor_id") or 0)
                nome = request.form.get("nome", "").strip()
                especie = request.form.get("especie", "").strip()
                raca = request.form.get("raca", "").strip()
                idade_informada = request.form.get("idade", "").strip()
                tutor = con.execute("SELECT id FROM tutores WHERE id=?", (tutor_id,)).fetchone()
                if not nome or not especie:
                    flash("Preencha o nome e a espécie do pet.", "error")
                elif idade_informada and int(idade_informada) < 0:
                    flash("A idade não pode ser negativa.", "error")
                elif not tutor:
                    flash("Selecione um tutor existente.", "error")
                else:
                    con.execute(
                        "INSERT INTO pets(nome,especie,raca,idade,tutor_id) VALUES(?,?,?,?,?)",
                        (nome, especie, raca, int(idade_informada) if idade_informada else None, tutor_id),
                    )
                    flash("Pet cadastrado e associado ao tutor.", "success")
            except ValueError:
                flash("Informe uma idade válida.", "error")
        busca = request.args.get("q", "").strip().lower()
        rows = [dict(row) for row in con.execute("""
            SELECT pets.*, tutores.nome AS tutor_nome
            FROM pets
            JOIN tutores ON tutores.id = pets.tutor_id
            ORDER BY pets.nome
        """).fetchall()]
        if busca:
            rows = [
                row for row in rows
                if any(busca in str(row.get(key) or "").lower()
                       for key in ("nome", "especie", "raca", "idade", "tutor_nome"))
            ]
    return render_template("pets.html", pets=rows, tutores=tutores_lista, busca=request.args.get("q", "").strip())


@app.route("/pets/<int:id>/editar", methods=["GET", "POST"])
@login_required
def editar_pet(id):
    with db() as con:
        pet = con.execute("SELECT * FROM pets WHERE id=?", (id,)).fetchone()
        if not pet:
            flash("Pet não encontrado.", "error")
            return redirect(url_for("pets"))
        tutores_lista = con.execute("SELECT id,nome FROM tutores ORDER BY nome").fetchall()
        if request.method == "POST":
            nome = request.form.get("nome", "").strip()
            especie = request.form.get("especie", "").strip()
            raca = request.form.get("raca", "").strip()
            idade_informada = request.form.get("idade", "").strip()
            try:
                tutor_id = int(request.form.get("tutor_id") or 0)
                idade = int(idade_informada) if idade_informada else None
                tutor = con.execute("SELECT id FROM tutores WHERE id=?", (tutor_id,)).fetchone()
                if not nome or not especie or not tutor or (idade is not None and idade < 0):
                    flash("Confira os campos obrigatórios, a idade e o tutor selecionado.", "error")
                else:
                    con.execute(
                        "UPDATE pets SET nome=?,especie=?,raca=?,idade=?,tutor_id=? WHERE id=?",
                        (nome, especie, raca, idade, tutor_id, id),
                    )
                    flash("Dados do pet atualizados.", "success")
                    return redirect(url_for("pets"))
            except ValueError:
                flash("Informe uma idade válida.", "error")
    return render_template("editar_pet.html", pet=pet, tutores=tutores_lista)


@app.post("/pets/<int:id>/excluir")
@login_required
def excluir_pet(id):
    with db() as con:
        try:
            cursor = con.execute("DELETE FROM pets WHERE id=?", (id,))
            if cursor.rowcount == 0:
                flash("Pet não encontrado.", "error")
            else:
                flash("Pet excluído com sucesso.", "success")
        except sqlite3.IntegrityError:
            flash("Este pet possui agendamentos vinculados e não pode ser excluído.", "error")
    return redirect(url_for("pets"))

@app.route("/agendamentos", methods=["GET", "POST"])
@login_required
def agendamentos():
    with db() as con:
        if request.method == "POST":
            try:
                data = request.form.get("data", "").strip()
                motivo = request.form.get("motivo", "").strip()
                tutor_id = int(request.form.get("tutor_id") or 0)
                pet_id = int(request.form.get("pet_id") or 0)
                if not data or not motivo:
                    raise ValueError
                datetime.fromisoformat(data)
                vinculo = con.execute(
                    "SELECT id FROM pets WHERE id=? AND tutor_id=?", (pet_id, tutor_id)
                ).fetchone()
                if not vinculo:
                    flash("Selecione um pet vinculado ao tutor escolhido.", "error")
                elif request.form.get("id"):
                    agendamento_id = int(request.form["id"])
                    cursor = con.execute(
                        "UPDATE agendamentos SET data=?, motivo=?, tutor_id=?, pet_id=? WHERE id=?",
                        (data, motivo, tutor_id, pet_id, agendamento_id),
                    )
                    flash("Agendamento atualizado." if cursor.rowcount else "Agendamento não encontrado.",
                          "success" if cursor.rowcount else "error")
                else:
                    con.execute(
                        "INSERT INTO agendamentos(data,motivo,tutor_id,pet_id) VALUES(?,?,?,?)",
                        (data, motivo, tutor_id, pet_id),
                    )
                    flash("Agendamento criado com sucesso.", "success")
            except (ValueError, KeyError):
                flash("Informe uma data, um horário e um motivo válidos.", "error")
        tutores_lista = con.execute("SELECT id,nome FROM tutores ORDER BY nome").fetchall()
        pets_lista = con.execute(
            "SELECT id,nome,tutor_id FROM pets ORDER BY nome"
        ).fetchall()
        busca = request.args.get("q", "").strip().lower()
        rows = [dict(row) for row in con.execute("""
            SELECT
                a.id, a.data, a.motivo, a.tutor_id, a.pet_id,
                t.nome AS tutor_nome, t.cpf AS tutor_cpf, t.telefone AS tutor_telefone, t.email AS tutor_email,
                p.nome AS pet_nome, p.especie AS pet_especie, p.raca AS pet_raca, p.idade AS pet_idade
            FROM agendamentos a
            JOIN tutores t ON t.id = a.tutor_id
            JOIN pets p ON p.id = a.pet_id
            ORDER BY a.data
        """).fetchall()]
        for row in rows:
            row["tutor_cpf"] = decrypt_cpf(row["tutor_cpf"])
        if busca:
            rows = [
                row for row in rows
                if any(busca in str(row.get(key) or "").lower()
                       for key in ("data", "motivo", "tutor_nome", "pet_nome"))
            ]
    return render_template(
        "agendamentos.html", agendamentos=rows, tutores=tutores_lista,
        pets=pets_lista, busca=request.args.get("q", "").strip(),
    )


@app.post("/agendamentos/<int:id>/excluir")
@login_required
def excluir_agendamento(id):
    with db() as con:
        cursor = con.execute("DELETE FROM agendamentos WHERE id=?", (id,))
        if cursor.rowcount == 0:
            flash("Agendamento não encontrado.", "error")
        else:
            flash("Agendamento excluído.", "success")
    return redirect(url_for("agendamentos"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
