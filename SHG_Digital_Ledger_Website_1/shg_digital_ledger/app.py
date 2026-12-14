import os, sqlite3, secrets, csv, io
from datetime import date, datetime, timedelta
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort, send_file
from werkzeug.security import generate_password_hash, check_password_hash

APP_DIR = os.path.dirname(os.path.abspath(__file__))

# On Render, set DATABASE_PATH to /var/data/shg_ledger.db and attach
# a persistent disk mounted at /var/data. Locally, use the project folder.
DB_PATH = os.environ.get(
    "DATABASE_PATH",
    os.path.join(APP_DIR, "shg_ledger.db")
)
os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("RENDER") == "true",
)

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=30)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA busy_timeout = 30000")
    return g.db

@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn: conn.close()

def init_db():
    schema = """
    CREATE TABLE IF NOT EXISTS accounts(
      id INTEGER PRIMARY KEY, role TEXT NOT NULL, username TEXT NOT NULL,
      password_hash TEXT NOT NULL, sangha_id INTEGER, member_id INTEGER,
      UNIQUE(role, username, sangha_id));
    CREATE TABLE IF NOT EXISTS sanghas(
      id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
      admin_username TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS members(
      id INTEGER PRIMARY KEY, sangha_id INTEGER NOT NULL, member_code TEXT NOT NULL,
      name TEXT NOT NULL, phone TEXT DEFAULT '', created_at TEXT NOT NULL,
      UNIQUE(sangha_id, member_code), FOREIGN KEY(sangha_id) REFERENCES sanghas(id));
    CREATE TABLE IF NOT EXISTS loans(
      id INTEGER PRIMARY KEY, sangha_id INTEGER NOT NULL, member_id INTEGER NOT NULL,
      principal REAL NOT NULL, annual_rate REAL NOT NULL, tenure_months INTEGER NOT NULL,
      loan_date TEXT NOT NULL, total_interest REAL NOT NULL, total_due REAL NOT NULL,
      monthly_due REAL NOT NULL, notes TEXT DEFAULT '', active INTEGER DEFAULT 1,
      FOREIGN KEY(sangha_id) REFERENCES sanghas(id), FOREIGN KEY(member_id) REFERENCES members(id));
    CREATE TABLE IF NOT EXISTS installments(
      id INTEGER PRIMARY KEY, loan_id INTEGER NOT NULL, installment_no INTEGER NOT NULL,
      due_date TEXT NOT NULL, due_amount REAL NOT NULL, paid_amount REAL DEFAULT 0,
      status TEXT DEFAULT 'Due', paid_at TEXT,
      FOREIGN KEY(loan_id) REFERENCES loans(id));
    CREATE TABLE IF NOT EXISTS transactions(
      id INTEGER PRIMARY KEY, sangha_id INTEGER NOT NULL, member_id INTEGER NOT NULL,
      loan_id INTEGER, kind TEXT NOT NULL, amount REAL NOT NULL, transaction_date TEXT NOT NULL,
      note TEXT DEFAULT '', receipt_code TEXT UNIQUE NOT NULL, created_by INTEGER NOT NULL,
      FOREIGN KEY(sangha_id) REFERENCES sanghas(id), FOREIGN KEY(member_id) REFERENCES members(id));
    CREATE TABLE IF NOT EXISTS savings(
      id INTEGER PRIMARY KEY, sangha_id INTEGER NOT NULL, member_id INTEGER NOT NULL,
      kind TEXT NOT NULL, amount REAL NOT NULL, transaction_date TEXT NOT NULL,
      note TEXT DEFAULT '', receipt_code TEXT UNIQUE NOT NULL, created_by INTEGER NOT NULL,
      FOREIGN KEY(sangha_id) REFERENCES sanghas(id), FOREIGN KEY(member_id) REFERENCES members(id));
    """
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(schema)
        conn.execute("CREATE TABLE IF NOT EXISTS owner_setup (id INTEGER PRIMARY KEY CHECK(id=1), done INTEGER DEFAULT 0)")
        conn.execute("INSERT OR IGNORE INTO owner_setup(id,done) VALUES(1,0)")
        conn.commit()

def setup_done():
    row = db().execute("SELECT COUNT(*) n FROM accounts WHERE role='owner'").fetchone()
    return row["n"] > 0

def current_account():
    if not session.get("account_id"): return None
    return db().execute("SELECT * FROM accounts WHERE id=?", (session["account_id"],)).fetchone()

def login_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            acc = current_account()
            if not acc: return redirect(url_for("login"))
            if roles and acc["role"] not in roles: abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return deco

@app.context_processor
def common():
    return {"account": current_account(), "today": date.today().isoformat()}

@app.route("/")
def index():
    if not setup_done(): return redirect(url_for("setup"))
    if current_account():
        role=current_account()["role"]
        return redirect(url_for("owner_dashboard" if role=="owner" else "admin_dashboard" if role=="admin" else "member_dashboard"))
    return redirect(url_for("login"))

@app.route("/setup", methods=["GET","POST"])
def setup():
    if setup_done(): return redirect(url_for("login"))
    if request.method=="POST":
        username=request.form.get("username","").strip()
        password=request.form.get("password","")
        if len(username)<3 or len(password)<8:
            flash("Use a username (3+ characters) and password (at least 8 characters).","error")
        else:
            db().execute("INSERT INTO accounts(role,username,password_hash) VALUES('owner',?,?)",
                         (username,generate_password_hash(password)))
            db().commit()
            flash("Owner account created. Log in to create your first Sangha.","success")
            return redirect(url_for("login"))
    return render_template("setup.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if not setup_done(): return redirect(url_for("setup"))
    if request.method=="POST":
        role=request.form.get("role","member")
        username=request.form.get("username","").strip()
        password=request.form.get("password","")
        code=request.form.get("code","").strip().upper()
        if role=="owner":
            acc=db().execute("SELECT * FROM accounts WHERE role='owner' AND username=?",(username,)).fetchone()
        else:
            shg=db().execute("SELECT id FROM sanghas WHERE code=?",(code,)).fetchone()
            acc=db().execute("SELECT * FROM accounts WHERE role=? AND username=? AND sangha_id=?",
                             (role,username,shg["id"] if shg else -1)).fetchone()
        if acc and check_password_hash(acc["password_hash"],password):
            session.clear(); session["account_id"]=acc["id"]
            return redirect(url_for("index"))
        flash("Login details did not match. Check your Sangha code, username and password.","error")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("login"))

@app.route("/owner", methods=["GET","POST"])
@login_required("owner")
def owner_dashboard():
    if request.method=="POST":
        name=request.form.get("name","").strip()
        code=request.form.get("code","").strip().upper().replace(" ","")
        username=request.form.get("username","").strip()
        password=request.form.get("password","")
        if not name or len(code)<3 or len(username)<3 or len(password)<8:
            flash("Enter Sangha name/code, admin username and password (8+ characters).","error")
        else:
            try:
                cur=db().execute("INSERT INTO sanghas(code,name,admin_username,created_at) VALUES(?,?,?,?)",
                                 (code,name,username,date.today().isoformat()))
                sid=cur.lastrowid
                db().execute("INSERT INTO accounts(role,username,password_hash,sangha_id) VALUES('admin',?,?,?)",
                             (username,generate_password_hash(password),sid))
                db().commit(); flash("Sangha and administrator created.","success")
            except sqlite3.IntegrityError: flash("That Sangha code is already in use.","error")
    sanghas=db().execute("SELECT s.*, (SELECT COUNT(*) FROM members m WHERE m.sangha_id=s.id) member_count FROM sanghas s ORDER BY name").fetchall()
    return render_template("owner.html",sanghas=sanghas)

def admin_sangha():
    acc=current_account()
    return db().execute("SELECT * FROM sanghas WHERE id=?",(acc["sangha_id"],)).fetchone()

@app.route("/admin")
@login_required("admin")
def admin_dashboard():
    s=admin_sangha(); conn=db()
    members=conn.execute("SELECT COUNT(*) n FROM members WHERE sangha_id=?",(s["id"],)).fetchone()["n"]
    loans=conn.execute("SELECT COALESCE(SUM(total_due),0) total, COALESCE(SUM(principal),0) principal FROM loans WHERE sangha_id=? AND active=1",(s["id"],)).fetchone()
    paid=conn.execute("SELECT COALESCE(SUM(amount),0) n FROM transactions WHERE sangha_id=?",(s["id"],)).fetchone()["n"]
    savings=conn.execute("SELECT COALESCE(SUM(CASE WHEN kind='Deposit' THEN amount ELSE -amount END),0) n FROM savings WHERE sangha_id=?",(s["id"],)).fetchone()["n"]
    due=conn.execute("""SELECT COUNT(*) n FROM installments i JOIN loans l ON l.id=i.loan_id
      WHERE l.sangha_id=? AND i.paid_amount<i.due_amount AND i.due_date<=?""",(s["id"],date.today().isoformat())).fetchone()["n"]
    recent=conn.execute("SELECT t.*,m.name,m.member_code FROM transactions t JOIN members m ON m.id=t.member_id WHERE t.sangha_id=? ORDER BY t.id DESC LIMIT 8",(s["id"],)).fetchall()
    return render_template("admin.html",sangha=s,members=members,loans=loans,paid=paid,savings=savings,due=due,recent=recent)

@app.route("/members", methods=["GET","POST"])
@login_required("admin")
def members():
    s=admin_sangha(); conn=db()
    if request.method=="POST":
        name=request.form.get("name","").strip(); code=request.form.get("member_code","").strip().upper()
        username=request.form.get("username","").strip(); password=request.form.get("password","")
        if not name or not code or len(username)<3 or len(password)<8:
            flash("Enter name, member ID, username and password (8+ characters).","error")
        else:
            try:
                cur=conn.execute("INSERT INTO members(sangha_id,member_code,name,phone,created_at) VALUES(?,?,?,?,?)",
                                 (s["id"],code,name,request.form.get("phone","").strip(),date.today().isoformat()))
                mid=cur.lastrowid
                conn.execute("INSERT INTO accounts(role,username,password_hash,sangha_id,member_id) VALUES('member',?,?,?,?)",
                             (username,generate_password_hash(password),s["id"],mid))
                conn.commit(); flash("Member and private login created.","success")
            except sqlite3.IntegrityError: flash("Member ID or username already exists in this Sangha.","error")
    rows=conn.execute("SELECT m.*,a.username FROM members m LEFT JOIN accounts a ON a.member_id=m.id WHERE m.sangha_id=? ORDER BY m.name",(s["id"],)).fetchall()
    return render_template("members.html",sangha=s,members=rows)

def add_months(d, months):
    month=d.month-1+months; year=d.year+month//12; month=month%12+1
    import calendar
    day=min(d.day,calendar.monthrange(year,month)[1])
    return date(year,month,day)

@app.route("/loans", methods=["GET","POST"])
@login_required("admin")
def loans():
    s=admin_sangha(); conn=db()
    if request.method=="POST":
        try:
            mid=int(request.form["member_id"]); principal=round(float(request.form["principal"]),2)
            rate=float(request.form["annual_rate"]); months=int(request.form["tenure"])
            start=date.fromisoformat(request.form["loan_date"])
            member=conn.execute("SELECT id FROM members WHERE id=? AND sangha_id=?",(mid,s["id"])).fetchone()
            if not member or principal<=0 or rate<0 or not 1<=months<=120: raise ValueError()
            interest=round(principal*rate/100*months/12,2)
            total=round(principal+interest,2); monthly=round(total/months,2)
            cur=conn.execute("""INSERT INTO loans(sangha_id,member_id,principal,annual_rate,tenure_months,loan_date,total_interest,total_due,monthly_due,notes)
              VALUES(?,?,?,?,?,?,?,?,?,?)""",(s["id"],mid,principal,rate,months,start.isoformat(),interest,total,monthly,request.form.get("notes","")))
            lid=cur.lastrowid
            for n in range(1,months+1):
                due=monthly if n<months else round(total-monthly*(months-1),2)
                conn.execute("INSERT INTO installments(loan_id,installment_no,due_date,due_amount) VALUES(?,?,?,?)",
                             (lid,n,add_months(start,n).isoformat(),due))
            conn.commit(); flash(f"Loan created. Flat interest: ₹{interest:.2f}; total repayment: ₹{total:.2f}.","success")
        except (ValueError,KeyError): flash("Check member, amount, rate, date and tenure.","error")
    mem=conn.execute("SELECT id,name,member_code FROM members WHERE sangha_id=? ORDER BY name",(s["id"],)).fetchall()
    rows=conn.execute("""SELECT l.*,m.name,m.member_code,
      COALESCE((SELECT SUM(paid_amount) FROM installments WHERE loan_id=l.id),0) repaid
      FROM loans l JOIN members m ON m.id=l.member_id WHERE l.sangha_id=? ORDER BY l.id DESC""",(s["id"],)).fetchall()
    return render_template("loans.html",sangha=s,members=mem,loans=rows)

@app.route("/payments", methods=["GET","POST"])
@login_required("admin")
def payments():
    s=admin_sangha(); conn=db()
    if request.method=="POST":
        try:
            iid=int(request.form["installment_id"]); amount=round(float(request.form["amount"]),2)
            row=conn.execute("""SELECT i.*,l.sangha_id,l.member_id,l.id loan_id FROM installments i JOIN loans l ON l.id=i.loan_id
              WHERE i.id=? AND l.sangha_id=?""",(iid,s["id"])).fetchone()
            if not row or amount<=0 or amount>round(row["due_amount"]-row["paid_amount"],2)+0.001: raise ValueError()
            now=date.fromisoformat(request.form.get("payment_date") or date.today().isoformat())
            receipt="RCP-"+secrets.token_hex(5).upper()
            conn.execute("INSERT INTO transactions(sangha_id,member_id,loan_id,kind,amount,transaction_date,note,receipt_code,created_by) VALUES(?,?,?,'Loan repayment',?,?,?,?,?)",
                         (s["id"],row["member_id"],row["loan_id"],amount,now.isoformat(),request.form.get("note",""),receipt,current_account()["id"]))
            paid=round(row["paid_amount"]+amount,2)
            status="Paid" if paid+0.001>=row["due_amount"] else "Partially paid"
            conn.execute("UPDATE installments SET paid_amount=?,status=?,paid_at=? WHERE id=?",(paid,status,now.isoformat() if status=="Paid" else None,iid))
            conn.commit(); flash("Payment confirmed by administrator. Receipt "+receipt,"success")
        except (ValueError,KeyError): flash("Payment amount must be positive and cannot exceed the installment balance.","error")
    outstanding=conn.execute("""SELECT i.*,m.name,m.member_code,l.id loan_id FROM installments i JOIN loans l ON l.id=i.loan_id
      JOIN members m ON m.id=l.member_id WHERE l.sangha_id=? AND i.paid_amount<i.due_amount ORDER BY i.due_date""",(s["id"],)).fetchall()
    return render_template("payments.html",sangha=s,installments=outstanding)

@app.route("/deposits", methods=["GET","POST"])
@login_required("admin")
def deposits():
    s=admin_sangha(); conn=db()
    if request.method=="POST":
        try:
            mid=int(request.form["member_id"]); amount=round(float(request.form["amount"]),2)
            kind=request.form["kind"]; dt=date.fromisoformat(request.form.get("transaction_date") or date.today().isoformat())
            if amount<=0 or kind not in ("Deposit","Withdrawal") or not conn.execute("SELECT id FROM members WHERE id=? AND sangha_id=?",(mid,s["id"])).fetchone(): raise ValueError()
            receipt="SAV-"+secrets.token_hex(5).upper()
            conn.execute("INSERT INTO savings(sangha_id,member_id,kind,amount,transaction_date,note,receipt_code,created_by) VALUES(?,?,?,?,?,?,?,?)",
                         (s["id"],mid,kind,amount,dt.isoformat(),request.form.get("note",""),receipt,current_account()["id"]))
            conn.commit(); flash("Savings transaction recorded. Receipt "+receipt,"success")
        except (ValueError,KeyError): flash("Check member and amount.","error")
    mem=conn.execute("SELECT id,name,member_code FROM members WHERE sangha_id=? ORDER BY name",(s["id"],)).fetchall()
    rows=conn.execute("SELECT v.*,m.name,m.member_code FROM savings v JOIN members m ON m.id=v.member_id WHERE v.sangha_id=? ORDER BY v.id DESC LIMIT 100",(s["id"],)).fetchall()
    return render_template("deposits.html",sangha=s,members=mem,entries=rows)

@app.route("/member")
@login_required("member")
def member_dashboard():
    acc=current_account(); conn=db()
    m=conn.execute("SELECT m.*,s.name sangha_name,s.code FROM members m JOIN sanghas s ON s.id=m.sangha_id WHERE m.id=? AND m.sangha_id=?",(acc["member_id"],acc["sangha_id"])).fetchone()
    loans=conn.execute("""SELECT l.*,COALESCE((SELECT SUM(paid_amount) FROM installments WHERE loan_id=l.id),0) repaid
      FROM loans l WHERE l.member_id=? AND l.sangha_id=? ORDER BY l.id DESC""",(m["id"],m["sangha_id"])).fetchall()
    savings=conn.execute("SELECT *,CASE WHEN kind='Deposit' THEN amount ELSE -amount END signed FROM savings WHERE member_id=? AND sangha_id=? ORDER BY id DESC",(m["id"],m["sangha_id"])).fetchall()
    tx=conn.execute("SELECT * FROM transactions WHERE member_id=? AND sangha_id=? ORDER BY id DESC",(m["id"],m["sangha_id"])).fetchall()
    inst=conn.execute("""SELECT i.*,l.principal FROM installments i JOIN loans l ON l.id=i.loan_id
      WHERE l.member_id=? AND l.sangha_id=? AND i.paid_amount<i.due_amount ORDER BY i.due_date""",(m["id"],m["sangha_id"])).fetchall()
    savings_total=sum(x["signed"] for x in savings)
    return render_template("member.html",member=m,loans=loans,savings=savings,transactions=tx,installments=inst,savings_total=savings_total)

@app.route("/passbook")
@login_required("member")
def passbook():
    acc=current_account(); conn=db()
    m=conn.execute("SELECT * FROM members WHERE id=? AND sangha_id=?",(acc["member_id"],acc["sangha_id"])).fetchone()
    tx=conn.execute("SELECT * FROM transactions WHERE member_id=? AND sangha_id=? ORDER BY transaction_date,id",(m["id"],m["sangha_id"])).fetchall()
    sv=conn.execute("SELECT * FROM savings WHERE member_id=? AND sangha_id=? ORDER BY transaction_date,id",(m["id"],m["sangha_id"])).fetchall()
    return render_template("passbook.html",member=m,transactions=tx,savings=sv)

@app.route("/reports.csv")
@login_required("admin")
def reports():
    s=admin_sangha(); conn=db(); out=io.StringIO(); w=csv.writer(out)
    w.writerow(["Member ID","Member Name","Loan Principal","Loan Interest","Loan Total","Repaid","Outstanding","Savings Balance"])
    rows=conn.execute("""SELECT m.member_code,m.name,
      COALESCE((SELECT SUM(principal) FROM loans l WHERE l.member_id=m.id),0),
      COALESCE((SELECT SUM(total_interest) FROM loans l WHERE l.member_id=m.id),0),
      COALESCE((SELECT SUM(total_due) FROM loans l WHERE l.member_id=m.id),0),
      COALESCE((SELECT SUM(paid_amount) FROM installments i JOIN loans l ON l.id=i.loan_id WHERE l.member_id=m.id),0),
      COALESCE((SELECT SUM(due_amount-paid_amount) FROM installments i JOIN loans l ON l.id=i.loan_id WHERE l.member_id=m.id),0),
      COALESCE((SELECT SUM(CASE WHEN kind='Deposit' THEN amount ELSE -amount END) FROM savings v WHERE v.member_id=m.id),0)
      FROM members m WHERE m.sangha_id=? ORDER BY m.name""",(s["id"],)).fetchall()
    for r in rows: w.writerow(list(r))
    mem=io.BytesIO(out.getvalue().encode("utf-8-sig")); mem.seek(0)
    return send_file(mem,mimetype="text/csv",as_attachment=True,download_name=f"{s['code']}_financial_report.csv")

@app.route("/password", methods=["GET","POST"])
@login_required("admin","member","owner")
def password():
    acc=current_account()
    if request.method=="POST":
        old=request.form.get("old",""); new=request.form.get("new","")
        if not check_password_hash(acc["password_hash"],old): flash("Current password is incorrect.","error")
        elif len(new)<8: flash("New password must be at least 8 characters.","error")
        else:
            db().execute("UPDATE accounts SET password_hash=? WHERE id=?",(generate_password_hash(new),acc["id"]))
            db().commit(); flash("Password changed.","success")
    return render_template("password.html")

@app.errorhandler(403)
def forbidden(_): return render_template("error.html",code=403,message="You do not have permission to open this page."),403

# Initialize tables when the module is imported by Gunicorn on Render.
# CREATE TABLE IF NOT EXISTS keeps existing data intact.
init_db()

if __name__ == "__main__":
    # Local development only. Render runs the app with Gunicorn.
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
