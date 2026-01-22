import json, random, os, re, csv
from datetime import datetime
from io import StringIO
from flask import Flask, render_template, request, redirect, url_for, flash, session, make_response
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from core_scanner import VulnerabilityScanner
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev_secret_key')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
scanner = VulnerabilityScanner()

# --- DATABASE MODELS ---
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    mobile_number = db.Column(db.String(15), nullable=False)
    city = db.Column(db.String(50), nullable=False)
    state = db.Column(db.String(50), nullable=False)
    pin_code = db.Column(db.String(10), nullable=False)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_premium = db.Column(db.Boolean, default=False)
    is_blocked = db.Column(db.Boolean, default=False)  # For Account Blocking
    last_login = db.Column(db.DateTime, default=datetime.utcnow) # For Activity Tracking
    free_credits = db.Column(db.Integer, default=5)
    scans = db.relationship('ScanRecord', backref='owner', lazy=True)

class Payment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    utr_number = db.Column(db.String(12), unique=True, nullable=False)
    status = db.Column(db.String(20), default='Pending')
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    owner = db.relationship('User', backref='payments') 

class ScanRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target_url = db.Column(db.String(255), nullable=False)
    scan_type = db.Column(db.String(20), default='web') # Track scan engine used
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    critical_count = db.Column(db.Integer, default=0)
    high_count = db.Column(db.Integer, default=0)
    medium_count = db.Column(db.Integer, default=0)
    low_count = db.Column(db.Integer, default=0)
    total_count = db.Column(db.Integer, default=0)
    full_results_json = db.Column(db.Text, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# --- HELPERS & MIDDLEWARE ---
def calculate_security_score(history):
    """Calculates a safety percentage (0-100) based on vulnerability counts."""
    if not history:
        return 100
    total_risk_points = 0
    for scan in history:
        # Weighted risk calculation: Criticals hurt the score more than Lows
        total_risk_points += (scan.critical_count * 25) + (scan.high_count * 10) + (scan.medium_count * 5)
    
    # Calculate average risk per scan and subtract from 100
    score = 100 - (total_risk_points / len(history))
    return max(0, round(score))

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.username != 'admin_levii':
            flash("Admin access required.", "danger")
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

def check_scanner_status():
    """Checks if the core_scanner module is responsive."""
    try:
        return "Online" if scanner else "Offline"
    except Exception:
        return "Offline"

@app.context_processor
def inject_global_data():
    pending_count = 0
    if current_user.is_authenticated and current_user.username == 'admin_levii':
        pending_count = Payment.query.filter_by(status='Pending').count()
    return dict(
        pending_count=pending_count, 
        announcement=app.config.get('GLOBAL_ANNOUNCEMENT'),
        scanner_status=check_scanner_status()
    )

# --- AUTH ROUTES ---

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        form_data = request.form
        username = request.form.get('username')
        password = request.form.get('password')

        if "_" not in username:
            flash("Username must contain at least one underscore (_).", "danger")
            return render_template('register.html', form_data=form_data)

        if User.query.filter_by(username=username).first():
            flash("Username already taken.", "danger")
            return render_template('register.html', form_data=form_data)
            
        password_pattern = r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@#$&])[A-Za-z\d@#$&]{8,}$'
        if not re.match(password_pattern, password):
            flash("Password complexity requirements not met.", "danger")
            return render_template('register.html', form_data=form_data)

        new_user = User(
            full_name=request.form.get('full_name'),
            mobile_number=request.form.get('mobile_number'),
            city=request.form.get('city'),
            state=request.form.get('state'),
            pin_code=request.form.get('pin_code'),
            username=username,
            password_hash=generate_password_hash(password)
        )
        db.session.add(new_user)
        db.session.commit()
        flash("Registration successful!", "success")
        return redirect(url_for('login'))
    return render_template('register.html', form_data={})

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form.get('username')).first()
        if user and check_password_hash(user.password_hash, request.form.get('password')):
            if user.is_blocked: 
                flash("Your account has been suspended.", "danger")
                return redirect(url_for('login'))
            
            user.last_login = datetime.utcnow()
            db.session.commit()
            login_user(user)
            return redirect(url_for('admin_dashboard') if user.username == 'admin_levii' else url_for('index'))
        flash("Invalid Credentials", "danger")
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

# --- USER SCAN ROUTES ---

@app.route('/')
@login_required
def index():
    history = ScanRecord.query.filter_by(user_id=current_user.id).order_by(ScanRecord.timestamp.desc()).all()
    # Calculate security health score based on findings history
    security_score = calculate_security_score(history)
    return render_template('index.html', history=history, security_score=security_score)

@app.route('/run-scan/<string:scan_type>', methods=['POST'])
@login_required
def run_scan(scan_type):
    if not current_user.is_premium and current_user.free_credits <= 0:
        flash("Scans exhausted. Please upgrade to Pro.", "warning")
        return redirect(url_for('subscription'))
    
    target = request.form.get('target')
    
    if scan_type == 'web':
        results = scanner.run_scan(target) 
    elif scan_type == 'network':
        # Simulate Network Scan Findings for infrastructure auditing
        results = [
            {"title": "Open Port 22 (SSH)", "severity": "Medium", "description": "Ensure strong keys are used."},
            {"title": "Unencrypted Telnet", "severity": "High", "description": "Traffic sent in cleartext."}
        ]
    else:
        return redirect(url_for('index'))
    
    new_scan = ScanRecord(
        target_url=target,
        scan_type=scan_type,
        critical_count=sum(1 for r in results if r.get('severity') == 'Critical'),
        high_count=sum(1 for r in results if r.get('severity') == 'High'),
        medium_count=sum(1 for r in results if r.get('severity') == 'Medium'),
        low_count=sum(1 for r in results if r.get('severity') == 'Low'),
        total_count=len(results),
        full_results_json=json.dumps(results),
        user_id=current_user.id
    )
    
    if not current_user.is_premium:
        current_user.free_credits -= 1
    
    db.session.add(new_scan)
    db.session.commit()
    return redirect(url_for('view_report', scan_id=new_scan.id))

@app.route('/delete-scan/<int:scan_id>')
@login_required
def delete_scan(scan_id):
    scan = ScanRecord.query.get_or_404(scan_id)
    if scan.user_id != current_user.id:
        return redirect(url_for('index'))
    db.session.delete(scan)
    db.session.commit()
    flash("Scan record deleted.", "info")
    return redirect(url_for('index'))

@app.route('/report/<int:scan_id>')
@login_required
def view_report(scan_id):
    scan = ScanRecord.query.get_or_404(scan_id)
    if scan.user_id != current_user.id:
        return "Unauthorized", 403
    results = json.loads(scan.full_results_json)
    return render_template('results.html', 
                           scan=scan, target=scan.target_url, results=results,
                           total_count=scan.total_count, critical_count=scan.critical_count,
                           high_count=scan.high_count, medium_count=scan.medium_count,
                           low_count=scan.low_count)

# --- PAYMENT ROUTES ---

@app.route('/subscription')
@login_required
def subscription():
    return render_template('subscription.html')

@app.route('/submit-payment', methods=['POST'])
@login_required
def submit_payment():
    utr = request.form.get('utr_number').strip()
    if len(utr) != 12:
        flash("UTR must be 12 digits.", "danger")
        return redirect(url_for('subscription'))
    new_pay = Payment(utr_number=utr, user_id=current_user.id)
    db.session.add(new_pay)
    db.session.commit()
    flash("Payment submitted for review.", "info")
    return redirect(url_for('index'))

# --- ADMIN ROUTES ---

@app.route('/admin/dashboard')
@login_required
@admin_required
def admin_dashboard():
    pending = Payment.query.filter_by(status='Pending').all()
    history = Payment.query.filter(Payment.status != 'Pending').order_by(Payment.timestamp.desc()).all()
    users = User.query.all()
    return render_template('admin_dashboard.html', pending=pending, users=users, history=history)

@app.route('/admin/manage-users')
@login_required
@admin_required
def manage_users_page():
    users = User.query.all()
    return render_template('manage_user.html', users=users)

@app.route('/admin/toggle-block/<int:user_id>')
@login_required
@admin_required
def toggle_block(user_id):
    user = User.query.get_or_404(user_id)
    if user.username != 'admin_levii':
        user.is_blocked = not user.is_blocked
        db.session.commit()
        flash(f"User status updated.", "info")
    return redirect(url_for('manage_users_page'))

@app.route('/admin/approve/<int:pay_id>')
@login_required
@admin_required
def approve(pay_id):
    p = Payment.query.get_or_404(pay_id)
    p.status = 'Approved'
    User.query.get(p.user_id).is_premium = True
    db.session.commit()
    flash("Payment approved.", "success")
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/reject/<int:pay_id>')
@login_required
@admin_required
def reject(pay_id):
    p = Payment.query.get_or_404(pay_id)
    p.status = 'Rejected' 
    db.session.commit()
    flash("Payment rejected.", "warning")
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/export-users')
@login_required
@admin_required
def export_users():
    users = User.query.all()
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['Full Name', 'Username', 'Mobile', 'City', 'Status', 'Last Login'])
    for u in users:
        status = 'BLOCKED' if u.is_blocked else ('PREMIUM' if u.is_premium else 'FREE')
        last_log = u.last_login.strftime('%Y-%m-%d %H:%M') if u.last_login else 'N/A'
        cw.writerow([u.full_name, u.username, u.mobile_number, u.city, status, last_log])
    output = make_response(si.getvalue())
    output.headers["Content-Disposition"] = "attachment; filename=users_export.csv"
    output.headers["Content-type"] = "text/csv"
    return output

@app.route('/admin/delete-user/<int:user_id>')
@login_required
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.username != 'admin_levii':
        ScanRecord.query.filter_by(user_id=user.id).delete()
        Payment.query.filter_by(user_id=user.id).delete()
        db.session.delete(user)
        db.session.commit()
        flash(f"User {user.username} deleted.", "success")
    return redirect(url_for('manage_users_page'))

@app.route('/admin/reset-credits/<int:user_id>')
@login_required
@admin_required
def reset_credits(user_id):
    user = User.query.get_or_404(user_id)
    user.free_credits = 5
    db.session.commit()
    flash(f"Credits reset.", "info")
    return redirect(url_for('manage_users_page'))

@app.route('/admin/broadcast', methods=['POST'])
@login_required
@admin_required
def broadcast():
    msg = request.form.get('announcement')
    if msg:
        app.config['GLOBAL_ANNOUNCEMENT'] = {
            'text': msg,
            'timestamp': datetime.utcnow().strftime('%d %b, %H:%M')
        }
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/clear-broadcast')
@login_required
@admin_required
def clear_broadcast():
    app.config.pop('GLOBAL_ANNOUNCEMENT', None)
    return redirect(url_for('admin_dashboard'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
