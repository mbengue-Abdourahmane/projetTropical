"""
Cabinet Médical - Backend Flask + MySQL
Lancer : python app.py
Installer : pip install flask flask-cors pymysql
"""

from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import pymysql
import hashlib
import os
import secrets
from datetime import datetime, date
from functools import wraps

app = Flask(__name__, static_folder='.')
CORS(app)

# ─── Configuration MySQL ───────────────────────────────────────────────────────
DB_CONFIG = {
    'host':     'localhost',
    'port':     3306,
    'user':     'root',
    'password': 'votre_mot_de_passe',   # ← Modifier ici
    'db':       'cabinet_medical',
    'charset':  'utf8mb4',
    'cursorclass': pymysql.cursors.DictCursor,
    'autocommit': True,
}

# Sessions simples en mémoire (token → utilisateur)
SESSIONS = {}

# ─── Helpers DB ───────────────────────────────────────────────────────────────
def get_db():
    return pymysql.connect(**DB_CONFIG)

def query(sql, params=(), one=False):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            result = cur.fetchone() if one else cur.fetchall()
        return result
    finally:
        conn.close()

def execute(sql, params=()):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            conn.commit()
            return cur.lastrowid
    finally:
        conn.close()

def hash_password(pwd):
    return hashlib.sha256(pwd.encode()).hexdigest()

# ─── Décorateur authentification ──────────────────────────────────────────────
def login_required(roles=None):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            token = request.headers.get('Authorization', '').replace('Bearer ', '')
            if not token or token not in SESSIONS:
                return jsonify({'erreur': 'Non authentifié'}), 401
            user = SESSIONS[token]
            if roles and user['role'] not in roles:
                return jsonify({'erreur': 'Accès refusé'}), 403
            request.user = user
            return f(*args, **kwargs)
        return wrapper
    return decorator

# ─── Servir les fichiers statiques ────────────────────────────────────────────
@app.route('/')
def index():
    return send_from_directory('.', 'index.html')

@app.route('/<path:filename>')
def static_files(filename):
    return send_from_directory('.', filename)

# ══════════════════════════════════════════════════════════════════════════════
# AUTH
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    email = data.get('email', '').strip()
    mdp   = data.get('mot_de_passe', '')

    user = query(
        'SELECT * FROM utilisateurs WHERE email=%s AND actif=1',
        (email,), one=True
    )
    if not user or user['mot_de_passe'] != hash_password(mdp):
        return jsonify({'erreur': 'Email ou mot de passe incorrect'}), 401

    # Récupérer profil selon rôle
    profil = None
    if user['role'] == 'medecin':
        profil = query('SELECT * FROM medecins WHERE utilisateur_id=%s', (user['id'],), one=True)
    elif user['role'] == 'patient':
        profil = query('SELECT * FROM patients WHERE utilisateur_id=%s', (user['id'],), one=True)

    token = secrets.token_hex(32)
    SESSIONS[token] = {
        'id': user['id'],
        'email': user['email'],
        'role': user['role'],
        'profil': profil,
        'profil_id': profil['id'] if profil else None,
    }
    return jsonify({'token': token, 'utilisateur': SESSIONS[token]})

@app.route('/api/logout', methods=['POST'])
def logout():
    token = request.headers.get('Authorization', '').replace('Bearer ', '')
    SESSIONS.pop(token, None)
    return jsonify({'message': 'Déconnecté'})

# ══════════════════════════════════════════════════════════════════════════════
# PATIENTS
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/api/patients', methods=['GET'])
@login_required(roles=['accueil', 'medecin'])
def get_patients():
    search = request.args.get('search', '')
    if search:
        rows = query(
            "SELECT p.*, u.email FROM patients p LEFT JOIN utilisateurs u ON p.utilisateur_id=u.id "
            "WHERE p.nom LIKE %s OR p.prenom LIKE %s OR p.numero_patient LIKE %s ORDER BY p.nom",
            (f'%{search}%', f'%{search}%', f'%{search}%')
        )
    else:
        rows = query(
            "SELECT p.*, u.email FROM patients p LEFT JOIN utilisateurs u ON p.utilisateur_id=u.id ORDER BY p.nom"
        )
    # Convertir les dates en string
    for r in rows:
        if isinstance(r.get('date_naissance'), date):
            r['date_naissance'] = r['date_naissance'].isoformat()
        if isinstance(r.get('created_at'), datetime):
            r['created_at'] = r['created_at'].isoformat()
    return jsonify(rows)

@app.route('/api/patients/<int:pid>', methods=['GET'])
@login_required()
def get_patient(pid):
    user = request.user
    if user['role'] == 'patient' and user['profil_id'] != pid:
        return jsonify({'erreur': 'Accès refusé'}), 403
    row = query(
        "SELECT p.*, u.email FROM patients p LEFT JOIN utilisateurs u ON p.utilisateur_id=u.id WHERE p.id=%s",
        (pid,), one=True
    )
    if not row:
        return jsonify({'erreur': 'Patient introuvable'}), 404
    if isinstance(row.get('date_naissance'), date):
        row['date_naissance'] = row['date_naissance'].isoformat()
    return jsonify(row)

@app.route('/api/patients', methods=['POST'])
@login_required(roles=['accueil'])
def creer_patient():
    d = request.json
    if not all([d.get('nom'), d.get('prenom'), d.get('date_naissance'), d.get('sexe')]):
        return jsonify({'erreur': 'Champs obligatoires manquants'}), 400

    utilisateur_id = None
    if d.get('email') and d.get('mot_de_passe'):
        try:
            utilisateur_id = execute(
                "INSERT INTO utilisateurs (email, mot_de_passe, role) VALUES (%s,%s,'patient')",
                (d['email'], hash_password(d['mot_de_passe']))
            )
        except Exception:
            return jsonify({'erreur': 'Email déjà utilisé'}), 409

    # Générer numéro patient
    annee = datetime.now().year
    count = query(f"SELECT COUNT(*) AS n FROM patients WHERE YEAR(created_at)={annee}", one=True)['n']
    numero = f"PAT-{annee}-{str(count+1).zfill(4)}"

    pid = execute(
        "INSERT INTO patients (utilisateur_id,nom,prenom,date_naissance,sexe,telephone,adresse,groupe_sanguin,numero_patient) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (utilisateur_id, d['nom'], d['prenom'], d['date_naissance'], d['sexe'],
         d.get('telephone',''), d.get('adresse',''), d.get('groupe_sanguin',''), numero)
    )
    return jsonify({'message': 'Patient créé', 'id': pid, 'numero_patient': numero}), 201

@app.route('/api/patients/<int:pid>', methods=['PUT'])
@login_required(roles=['accueil'])
def modifier_patient(pid):
    d = request.json
    execute(
        "UPDATE patients SET nom=%s,prenom=%s,date_naissance=%s,sexe=%s,telephone=%s,adresse=%s,groupe_sanguin=%s WHERE id=%s",
        (d['nom'],d['prenom'],d['date_naissance'],d['sexe'],d.get('telephone',''),d.get('adresse',''),d.get('groupe_sanguin',''),pid)
    )
    return jsonify({'message': 'Patient mis à jour'})

# ══════════════════════════════════════════════════════════════════════════════
# MÉDECINS
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/api/medecins', methods=['GET'])
@login_required()
def get_medecins():
    rows = query("SELECT m.*, u.email FROM medecins m JOIN utilisateurs u ON m.utilisateur_id=u.id ORDER BY m.nom")
    return jsonify(rows)

@app.route('/api/medecins', methods=['POST'])
@login_required(roles=['accueil'])
def creer_medecin():
    d = request.json
    if not all([d.get('nom'), d.get('prenom'), d.get('specialite'), d.get('email'), d.get('mot_de_passe')]):
        return jsonify({'erreur': 'Champs obligatoires manquants'}), 400
    try:
        uid = execute(
            "INSERT INTO utilisateurs (email, mot_de_passe, role) VALUES (%s,%s,'medecin')",
            (d['email'], hash_password(d['mot_de_passe']))
        )
    except Exception:
        return jsonify({'erreur': 'Email déjà utilisé'}), 409
    mid = execute(
        "INSERT INTO medecins (utilisateur_id,nom,prenom,specialite,telephone,numero_ordre) VALUES (%s,%s,%s,%s,%s,%s)",
        (uid, d['nom'], d['prenom'], d['specialite'], d.get('telephone',''), d.get('numero_ordre',''))
    )
    return jsonify({'message': 'Médecin créé', 'id': mid}), 201

# ══════════════════════════════════════════════════════════════════════════════
# RENDEZ-VOUS
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/api/rendezvous', methods=['GET'])
@login_required()
def get_rendezvous():
    user = request.user
    base = """
        SELECT r.*, CONCAT(p.prenom,' ',p.nom) AS patient_nom,
               CONCAT(m.prenom,' ',m.nom) AS medecin_nom, m.specialite
        FROM rendez_vous r
        JOIN patients p ON r.patient_id=p.id
        JOIN medecins m ON r.medecin_id=m.id
        WHERE 1=1
    """
    params = []
    if user['role'] == 'medecin':
        base += ' AND r.medecin_id=%s'; params.append(user['profil_id'])
    elif user['role'] == 'patient':
        base += ' AND r.patient_id=%s'; params.append(user['profil_id'])

    if request.args.get('date'):
        base += ' AND r.date_rdv=%s'; params.append(request.args['date'])

    base += ' ORDER BY r.date_rdv ASC, r.heure_rdv ASC'
    rows = query(base, params)
    for r in rows:
        for k in ['date_rdv','created_at']:
            if isinstance(r.get(k), (date, datetime)):
                r[k] = r[k].isoformat()
        if isinstance(r.get('heure_rdv'), object) and hasattr(r['heure_rdv'], 'seconds'):
            # timedelta → string HH:MM
            s = r['heure_rdv'].seconds
            r['heure_rdv'] = f"{s//3600:02d}:{(s%3600)//60:02d}"
    return jsonify(rows)

@app.route('/api/rendezvous', methods=['POST'])
@login_required(roles=['accueil'])
def creer_rendezvous():
    d = request.json
    if not all([d.get('patient_id'), d.get('medecin_id'), d.get('date_rdv'), d.get('heure_rdv')]):
        return jsonify({'erreur': 'Champs obligatoires manquants'}), 400
    conflit = query(
        "SELECT id FROM rendez_vous WHERE medecin_id=%s AND date_rdv=%s AND heure_rdv=%s AND statut!='annule'",
        (d['medecin_id'], d['date_rdv'], d['heure_rdv']), one=True
    )
    if conflit:
        return jsonify({'erreur': 'Ce créneau est déjà pris'}), 409
    rid = execute(
        "INSERT INTO rendez_vous (patient_id,medecin_id,date_rdv,heure_rdv,motif) VALUES (%s,%s,%s,%s,%s)",
        (d['patient_id'], d['medecin_id'], d['date_rdv'], d['heure_rdv'], d.get('motif',''))
    )
    return jsonify({'message': 'Rendez-vous créé', 'id': rid}), 201

@app.route('/api/rendezvous/<int:rid>', methods=['PUT'])
@login_required(roles=['accueil', 'medecin'])
def modifier_rendezvous(rid):
    d = request.json
    execute(
        "UPDATE rendez_vous SET statut=%s, notes=%s WHERE id=%s",
        (d.get('statut','planifie'), d.get('notes',''), rid)
    )
    return jsonify({'message': 'Rendez-vous mis à jour'})

@app.route('/api/rendezvous/<int:rid>', methods=['DELETE'])
@login_required(roles=['accueil'])
def annuler_rendezvous(rid):
    execute("UPDATE rendez_vous SET statut='annule' WHERE id=%s", (rid,))
    return jsonify({'message': 'Rendez-vous annulé'})

# ══════════════════════════════════════════════════════════════════════════════
# CONSULTATIONS
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/api/consultations', methods=['GET'])
@login_required()
def get_consultations():
    user = request.user
    patient_id = request.args.get('patient_id')
    if user['role'] == 'patient':
        patient_id = user['profil_id']
    rows = query(
        """SELECT c.*, CONCAT(m.prenom,' ',m.nom) AS medecin_nom,
                  CONCAT(p.prenom,' ',p.nom) AS patient_nom,
                  o.contenu AS ordonnance
           FROM consultations c
           JOIN medecins m ON c.medecin_id=m.id
           JOIN patients p ON c.patient_id=p.id
           LEFT JOIN ordonnances o ON o.consultation_id=c.id
           WHERE c.patient_id=%s ORDER BY c.date_consultation DESC""",
        (patient_id,)
    )
    for r in rows:
        if isinstance(r.get('date_consultation'), datetime):
            r['date_consultation'] = r['date_consultation'].isoformat()
    return jsonify(rows)

@app.route('/api/consultations', methods=['POST'])
@login_required(roles=['medecin'])
def creer_consultation():
    d = request.json
    user = request.user
    cid = execute(
        """INSERT INTO consultations
           (rendez_vous_id,patient_id,medecin_id,date_consultation,
            symptomes,diagnostic,traitement,tension_arterielle,temperature,poids,notes)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (d.get('rendez_vous_id'), d['patient_id'], user['profil_id'],
         d.get('date_consultation', datetime.now().isoformat()),
         d.get('symptomes',''), d.get('diagnostic',''), d.get('traitement',''),
         d.get('tension_arterielle',''), d.get('temperature'), d.get('poids'),
         d.get('notes',''))
    )
    if d.get('ordonnance'):
        execute(
            "INSERT INTO ordonnances (consultation_id,contenu,date_ordonnance) VALUES (%s,%s,%s)",
            (cid, d['ordonnance'], date.today().isoformat())
        )
    if d.get('rendez_vous_id'):
        execute("UPDATE rendez_vous SET statut='termine' WHERE id=%s", (d['rendez_vous_id'],))
    return jsonify({'message': 'Consultation enregistrée', 'id': cid}), 201

# ══════════════════════════════════════════════════════════════════════════════
# STATS (tableau de bord)
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/api/stats', methods=['GET'])
@login_required(roles=['accueil'])
def get_stats():
    aujourd = date.today().isoformat()
    return jsonify({
        'patients':    query("SELECT COUNT(*) AS n FROM patients", one=True)['n'],
        'medecins':    query("SELECT COUNT(*) AS n FROM medecins", one=True)['n'],
        'rdv_today':   query("SELECT COUNT(*) AS n FROM rendez_vous WHERE date_rdv=%s AND statut!='annule'", (aujourd,), one=True)['n'],
        'consultations': query("SELECT COUNT(*) AS n FROM consultations", one=True)['n'],
    })

# ══════════════════════════════════════════════════════════════════════════════
# INITIALISATION DB
# ══════════════════════════════════════════════════════════════════════════════

def init_db():
    sql = """
    CREATE DATABASE IF NOT EXISTS cabinet_medical CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
    """
    conn = pymysql.connect(
        host=DB_CONFIG['host'], port=DB_CONFIG['port'],
        user=DB_CONFIG['user'], password=DB_CONFIG['password'],
        charset='utf8mb4', cursorclass=pymysql.cursors.DictCursor
    )
    tables = [
        """CREATE TABLE IF NOT EXISTS utilisateurs (
            id INT AUTO_INCREMENT PRIMARY KEY,
            email VARCHAR(100) NOT NULL UNIQUE,
            mot_de_passe VARCHAR(255) NOT NULL,
            role ENUM('accueil','medecin','patient') NOT NULL,
            actif BOOLEAN DEFAULT TRUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )""",
        """CREATE TABLE IF NOT EXISTS medecins (
            id INT AUTO_INCREMENT PRIMARY KEY,
            utilisateur_id INT NOT NULL UNIQUE,
            nom VARCHAR(100) NOT NULL, prenom VARCHAR(100) NOT NULL,
            specialite VARCHAR(100) NOT NULL, telephone VARCHAR(20),
            numero_ordre VARCHAR(50),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (utilisateur_id) REFERENCES utilisateurs(id) ON DELETE CASCADE
        )""",
        """CREATE TABLE IF NOT EXISTS patients (
            id INT AUTO_INCREMENT PRIMARY KEY,
            utilisateur_id INT UNIQUE,
            nom VARCHAR(100) NOT NULL, prenom VARCHAR(100) NOT NULL,
            date_naissance DATE NOT NULL,
            sexe ENUM('M','F','Autre') NOT NULL,
            telephone VARCHAR(20), adresse TEXT,
            groupe_sanguin VARCHAR(5), numero_patient VARCHAR(20) UNIQUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (utilisateur_id) REFERENCES utilisateurs(id) ON DELETE SET NULL
        )""",
        """CREATE TABLE IF NOT EXISTS rendez_vous (
            id INT AUTO_INCREMENT PRIMARY KEY,
            patient_id INT NOT NULL, medecin_id INT NOT NULL,
            date_rdv DATE NOT NULL, heure_rdv TIME NOT NULL,
            motif VARCHAR(255),
            statut ENUM('planifie','confirme','annule','termine') DEFAULT 'planifie',
            notes TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
            FOREIGN KEY (medecin_id) REFERENCES medecins(id) ON DELETE CASCADE
        )""",
        """CREATE TABLE IF NOT EXISTS consultations (
            id INT AUTO_INCREMENT PRIMARY KEY,
            rendez_vous_id INT, patient_id INT NOT NULL, medecin_id INT NOT NULL,
            date_consultation DATETIME NOT NULL,
            symptomes TEXT, diagnostic TEXT, traitement TEXT,
            tension_arterielle VARCHAR(20), temperature DECIMAL(4,1),
            poids DECIMAL(5,2), notes TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (patient_id) REFERENCES patients(id) ON DELETE CASCADE,
            FOREIGN KEY (medecin_id) REFERENCES medecins(id) ON DELETE CASCADE
        )""",
        """CREATE TABLE IF NOT EXISTS ordonnances (
            id INT AUTO_INCREMENT PRIMARY KEY,
            consultation_id INT NOT NULL, contenu TEXT NOT NULL,
            date_ordonnance DATE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (consultation_id) REFERENCES consultations(id) ON DELETE CASCADE
        )""",
    ]
    try:
        with conn.cursor() as cur:
            cur.execute(f"CREATE DATABASE IF NOT EXISTS cabinet_medical CHARACTER SET utf8mb4")
            cur.execute("USE cabinet_medical")
            for sql in tables:
                cur.execute(sql)
            # Compte accueil par défaut (mot de passe : Admin1234!)
            cur.execute("SELECT id FROM utilisateurs WHERE email='accueil@cabinet.com'")
            if not cur.fetchone():
                cur.execute(
                    "INSERT INTO utilisateurs (email, mot_de_passe, role) VALUES (%s,%s,'accueil')",
                    ('accueil@cabinet.com', hash_password('Admin1234!'))
                )
        conn.commit()
        print("✅ Base de données initialisée")
        print("📧 Compte accueil : accueil@cabinet.com / Admin1234!")
    finally:
        conn.close()

# ─── Lancement ────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    print("🚀 Serveur démarré sur http://localhost:5000")
    app.run(debug=True, port=5000)
