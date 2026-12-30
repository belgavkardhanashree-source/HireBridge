import os, sqlite3, secrets
from datetime import date, timedelta
from functools import wraps
from xml.sax.saxutils import escape
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "db.sqlite")
PDF = os.path.join(BASE, "interview_details.pdf")
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(16)

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g: g.db.close()

def q(sql, *a): return db().execute(sql, a).fetchall()
def one(sql, *a): return db().execute(sql, a).fetchone()
def run(sql, *a):
    cur = db().execute(sql, a); db().commit(); return cur.lastrowid
def me():
    return one("SELECT * FROM users WHERE id=?", session.get("uid"))

@app.context_processor
def inject():
    session.setdefault("csrf", secrets.token_hex(16))
    return dict(user=me(), csrf=session["csrf"], today=date.today().isoformat())

@app.before_request
def check_csrf():
    if request.method == "POST" and request.form.get("csrf") != session.get("csrf"):
        abort(400)

def login_required(role=None):
    def deco(f):
        @wraps(f)
        def wrap(*a, **k):
            u = me()
            if not u:
                flash("Please log in first.", "warning")
                return redirect(url_for("login"))
            if role and u["role"] != role: abort(403)
            return f(*a, **k)
        return wrap
    return deco

def field(name): return request.form.get(name, "").strip()

def init_db():
    with sqlite3.connect(DB) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE,
          password TEXT, role TEXT, phone TEXT DEFAULT '', location TEXT DEFAULT '',
          skills TEXT DEFAULT '', education TEXT DEFAULT '', experience TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, employer_id INTEGER, title TEXT,
          company TEXT, location TEXT, type TEXT, salary TEXT, skills TEXT, description TEXT,
          status TEXT DEFAULT 'Open');
        CREATE TABLE IF NOT EXISTS applications(id INTEGER PRIMARY KEY, job_id INTEGER,
          seeker_id INTEGER, note TEXT, status TEXT DEFAULT 'Applied', idate TEXT,
          itime TEXT, venue TEXT, UNIQUE(job_id, seeker_id));""")
        if c.execute("SELECT 1 FROM users").fetchone(): return
        pw = generate_password_hash("demo123")
        c.executemany("INSERT INTO users(name,email,password,role,location,skills,education) VALUES(?,?,?,?,?,?,?)", [
            ("Priya Sharma", "employer@demo.com", pw, "Employer", "Bengaluru", "", ""),
            ("Rahul Patil", "seeker@demo.com", pw, "Job Seeker", "Belagavi", "Python, Flask, SQL", "BCA"),
            ("Sneha Kulkarni", "sneha@demo.com", pw, "Job Seeker", "Hubballi", "HTML, CSS, JS", "BCA")])
        c.executemany("INSERT INTO jobs(employer_id,title,company,location,type,salary,skills,description) VALUES(1,?,?,?,?,?,?,?)", [
            ("Python Developer", "TechNova", "Bengaluru", "Full-time", "₹5–7 LPA", "Python, Flask", "Build and maintain web APIs."),
            ("Web Design Intern", "PixelWorks", "Belagavi", "Internship", "₹10,000/month", "HTML, CSS", "Design responsive pages."),
            ("Data Analyst", "InsightCo", "Pune", "Full-time", "₹4–6 LPA", "SQL, Excel", "Prepare reports and dashboards."),
            ("Support Executive", "HelpDesk Pro", "Remote", "Part-time", "₹15,000/month", "Communication", "Assist customers by chat.")])
        soon = (date.today() + timedelta(days=7)).isoformat()
        c.executemany("INSERT INTO applications(job_id,seeker_id,note,status,idate,itime,venue) VALUES(?,?,?,?,?,?,?)", [
            (1, 2, "I enjoy Flask projects.", "Selected", soon, "10:30", "TechNova Office, Bengaluru"),
            (2, 3, "Portfolio available.", "Applied", None, None, None)])

@app.route("/")
def home():
    return render_template("home.html", jobs=q("SELECT * FROM jobs WHERE status='Open' ORDER BY id DESC LIMIT 3"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name, email, pw, role = field("name"), field("email").lower(), request.form.get("password", ""), field("role")
        if not name or "@" not in email or len(pw) < 6 or role not in ("Employer", "Job Seeker"):
            flash("Fill every field. Password needs 6+ characters.", "danger")
        elif one("SELECT 1 FROM users WHERE email=?", email):
            flash("That email is already registered.", "danger")
        else:
            run("INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)", name, email, generate_password_hash(pw), role)
            flash("Account created. Please log in.", "success")
            return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = one("SELECT * FROM users WHERE email=?", field("email").lower())
        if u and check_password_hash(u["password"], request.form.get("password", "")):
            session.clear(); session["uid"] = u["id"]
            return redirect(url_for("dashboard"))
        flash("Wrong email or password.", "danger")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/profile", methods=["GET", "POST"])
@login_required()
def profile():
    if request.method == "POST":
        keys = ["name", "phone", "location", "skills", "education", "experience"]
        run(f"UPDATE users SET {','.join(k+'=?' for k in keys)} WHERE id=?", *[field(k) for k in keys], session["uid"])
        flash("Profile saved.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html")

@app.route("/dashboard")
@login_required()
def dashboard():
    u = me()
    col = "j.employer_id" if u["role"] == "Employer" else "a.seeker_id"
    apps = q(f"""SELECT a.*, j.title, j.company, s.name FROM applications a JOIN jobs j ON j.id=a.job_id
                 JOIN users s ON s.id=a.seeker_id WHERE {col}=? ORDER BY a.id DESC""", u["id"])
    status, per = {}, {}
    for a in apps:
        status[a["status"]] = status.get(a["status"], 0) + 1
        per[a["title"]] = per.get(a["title"], 0) + 1
    return render_template("dashboard.html", apps=apps, status=status, per=per)

@app.route("/jobs")
def jobs():
    u, s, t = me(), request.args.get("q", ""), request.args.get("type", "")
    sql = "SELECT * FROM jobs WHERE (title||company||location||skills) LIKE ?"
    args = [f"%{s}%"]
    if u and u["role"] == "Employer":
        sql += " AND employer_id=?"; args.append(u["id"])
    else:
        sql += " AND status='Open'"
    if t:
        sql += " AND type=?"; args.append(t)
    return render_template("view.html", jobs=q(sql + " ORDER BY id DESC", *args), job=None)

@app.route("/job/<int:jid>")
def job_view(jid):
    u, job = me(), one("SELECT * FROM jobs WHERE id=?", jid)
    if not job: abort(404)
    owner = bool(u and u["id"] == job["employer_id"])
    mine = one("SELECT * FROM applications WHERE job_id=? AND seeker_id=?", jid, session.get("uid"))
    if job["status"] != "Open" and not owner and not mine: abort(404)
    applicants = q("""SELECT a.*, s.name, s.email, s.phone, s.skills, s.education, s.experience
        FROM applications a JOIN users s ON s.id=a.seeker_id WHERE job_id=?""", jid) if owner else []
    return render_template("view.html", job=job, owner=owner, mine=mine, applicants=applicants)

@app.route("/job/add", methods=["GET", "POST"])
@app.route("/job/<int:jid>/edit", methods=["GET", "POST"])
@login_required("Employer")
def add(jid=None):
    job = one("SELECT * FROM jobs WHERE id=? AND employer_id=?", jid, session["uid"]) if jid else None
    if jid and not job: abort(404)
    if request.method == "POST":
        keys = ["title", "company", "location", "type", "salary", "skills", "description", "status"]
        vals = [field(k) for k in keys]
        if not all(vals):
            flash("Fill every field.", "danger")
            return redirect(request.path)
        if jid:
            run(f"UPDATE jobs SET {','.join(k+'=?' for k in keys)} WHERE id=?", *vals, jid)
        else:
            jid = run(f"INSERT INTO jobs({','.join(keys)},employer_id) VALUES({'?,'*8}?)", *vals, session["uid"])
        flash("Job saved.", "success")
        return redirect(url_for("job_view", jid=jid))
    return render_template("add.html", job=job)

@app.route("/apply/<int:jid>", methods=["POST"])
@login_required("Job Seeker")
def apply(jid):
    if not one("SELECT 1 FROM jobs WHERE id=? AND status='Open'", jid): abort(404)
    run("INSERT OR IGNORE INTO applications(job_id,seeker_id,note) VALUES(?,?,?)", jid, session["uid"], field("note"))
    flash("Application sent.", "success")
    return redirect(url_for("job_view", jid=jid))

def get_app(aid):
    a = one("""SELECT a.*, j.title, j.company, j.employer_id, s.name, e.name AS hr, e.email AS hr_email
        FROM applications a JOIN jobs j ON j.id=a.job_id JOIN users s ON s.id=a.seeker_id
        JOIN users e ON e.id=j.employer_id WHERE a.id=?""", aid)
    if not a: abort(404)
    return a

@app.route("/decide/<int:aid>", methods=["POST"])
@login_required("Employer")
def decide(aid):
    a, st = get_app(aid), field("status")
    if a["employer_id"] != session["uid"]: abort(403)
    d, t, v = field("idate"), field("itime"), field("venue")
    if st == "Selected" and d >= date.today().isoformat() and t and v:
        run("UPDATE applications SET status=?,idate=?,itime=?,venue=? WHERE id=?", st, d, t, v, aid)
        flash("Candidate selected. The letter is ready.", "success")
    elif st == "Rejected":
        run("UPDATE applications SET status=?,idate=NULL,itime=NULL,venue=NULL WHERE id=?", st, aid)
        flash("Application rejected.", "info")
    else:
        flash("Enter a future date, time and venue.", "danger")
    return redirect(url_for("job_view", jid=a["job_id"]))

@app.route("/letter/<int:aid>")
@login_required()
def letter(aid):
    a = get_app(aid)
    if session["uid"] not in (a["seeker_id"], a["employer_id"]) or a["status"] != "Selected": abort(403)
    s = getSampleStyleSheet()
    lines = [f"Dear {a['name']},",
             f"You have been selected for an interview for the post of {a['title']} at {a['company']}.",
             f"Date: {a['idate']}", f"Time: {a['itime']}", f"Venue: {a['venue']}",
             "Please bring your resume, photo ID and education certificates.",
             f"Regards, {a['hr']} ({a['hr_email']})"]
    story = [Paragraph("Interview Call Letter", s["Title"]), Spacer(1, 20)]
    for line in lines:
        story += [Paragraph(escape(line), s["BodyText"]), Spacer(1, 10)]
    SimpleDocTemplate(PDF).build(story)
    return send_file(PDF, as_attachment=True, max_age=0)

init_db()
if __name__ == "__main__":
    app.run(debug=True)