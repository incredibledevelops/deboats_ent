from flask import send_from_directory
from flask import Flask, request, jsonify, render_template, session
from pymongo import MongoClient, ASCENDING, DESCENDING, ReturnDocument
from pymongo.errors import DuplicateKeyError, PyMongoError
from bson import ObjectId
from datetime import datetime, date, timedelta
from functools import wraps
import json, os, smtplib, random, string, re, hashlib, hmac, uuid
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from werkzeug.utils import secure_filename

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

# Optional security dependencies
try:
    import bcrypt
    HAS_BCRYPT = True
except Exception:
    HAS_BCRYPT = False

try:
    from flask_cors import CORS
    HAS_CORS = True
except Exception:
    HAS_CORS = False

try:
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address
    HAS_LIMITER = True
except Exception:
    HAS_LIMITER = False

app = Flask(__name__)

# Secret key: never ship a hardcoded default. Require env var or generate at runtime.
_env_secret = os.environ.get('SECRET_KEY', '').strip()
if not _env_secret:
    _env_secret = os.urandom(32).hex()
    print("[WARNING] SECRET_KEY not set in environment; using a random key for this session.")
app.secret_key = _env_secret

app.config['MONGO_URI'] = os.environ.get(
    'MONGO_URI', 'mongodb://admin:IncDev001%2E@localhost:27017/deboats_favour?authSource=admin'
)
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)

# --- Image uploads ---
UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
ALLOWED_IMAGE_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def allowed_image(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_IMAGE_EXTENSIONS

# CORS (controlled, credentials allowed)
if HAS_CORS:
    CORS(app, supports_credentials=True)

# Rate limiter (in-memory; use Redis-backed storage in production)
limiter = None
if HAS_LIMITER:
    limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")
    limiter.init_app(app)

# --- Direct PyMongo client (no Flask-PyMongo) ---
mongo_client = MongoClient(app.config['MONGO_URI'], serverSelectionTimeoutMS=5000)
try:
    db = mongo_client.get_default_database()
except Exception:
    db = mongo_client['deboats_favour']

# Collections
users_col        = db.users
categories_col   = db.categories
products_col     = db.products
customers_col    = db.customers
loyalty_tx_col   = db.loyalty_transactions
loyalty_rw_col   = db.loyalty_rewards
suppliers_col    = db.suppliers
sales_col        = db.sales
suspended_col    = db.suspended_sales
po_col           = db.purchase_orders
purchases_col    = db.purchases
stock_adj_col    = db.stock_adjustments
expenses_col     = db.expenses
budgets_col      = db.budgets
campaigns_col    = db.campaigns
settings_col     = db.settings
audit_col        = db.audit_logs
counters_col     = db.counters

# =============================================================================
# HELPERS
# =============================================================================

def next_id(name):
    """Atomic auto-increment counter per collection."""
    doc = counters_col.find_one_and_update(
        {'_id': name},
        {'$inc': {'seq': 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER
    )
    return doc['seq']


def get_setting(key, default=''):
    s = settings_col.find_one({'_id': key})
    return s.get('value', default) if s else default


def set_setting(key, value):
    settings_col.update_one(
        {'_id': key},
        {'$set': {'value': str(value)}},
        upsert=True
    )


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Unauthorized'}), 401
        return f(*args, **kwargs)
    return decorated


def require_admin(f):
    """Decorator: only users with Admin role can access."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Unauthorized'}), 401
        if session.get('user_role') != 'Admin':
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated


def log_action(action, details=None):
    try:
        audit_col.insert_one({
            'id': next_id('audit_logs'),
            'timestamp': datetime.utcnow().isoformat(),
            'user_id': session.get('user_id'),
            'user_name': session.get('user_name', 'Unknown'),
            'action': action,
            'details': details,
            'ip_address': request.remote_addr,
            'device_id': request.headers.get('X-Device-ID')
        })
    except Exception as e:
        print(f"[AUDIT ERROR] {e}")


# ---- Password hashing (bcrypt preferred, PBKDF2 fallback) ----
def hash_password(password: str) -> str:
    if HAS_BCRYPT:
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100_000)
    return 'pbkdf2_sha256$100000$' + salt.hex() + '$' + dk.hex()


def verify_password(password: str, stored: str) -> bool:
    if not stored:
        return False
    try:
        if HAS_BCRYPT and (stored.startswith('$2b$') or stored.startswith('$2a$') or stored.startswith('$2y$')):
            return bcrypt.checkpw(password.encode('utf-8'), stored.encode('utf-8'))
        if stored.startswith('pbkdf2_sha256$'):
            parts = stored.split('$')
            _, iterations, salt_hex, dk_hex = parts
            dk = hashlib.pbkdf2_hmac(
                'sha256',
                password.encode('utf-8'),
                bytes.fromhex(salt_hex),
                int(iterations),
            )
            return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False
    # Legacy plain-text fallback (allows migration of old clear-text passwords)
    return hmac.compare_digest(password or '', stored or '')


def safe_regex(pattern: str) -> str:
    """Escape user input so it can be used safely in a MongoDB $regex query."""
    return re.escape(pattern or '')


def safe_float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def generate_barcode(product_id):
    base = str(product_id).zfill(12)
    if len(base) > 12:
        base = base[-12:]
    check = sum(int(c) for c in base) % 10
    return base + str(check)


def generate_po_number():
    return f"PO-{datetime.now().strftime('%Y%m')}-{random.randint(1000, 9999)}"


def generate_resume_code():
    return ''.join(random.choices(string.ascii_uppercase + string.digits, k=8))


def send_sms(phone, message):
    try:
        print(f"[SMS] To: {phone}, Message: {message}")
        return True
    except Exception:
        return False


def send_email_alert(subject, body, to_email=None):
    server = None
    try:
        smtp_host = get_setting('smtp_host', 'smtp.gmail.com')
        smtp_port = safe_int(get_setting('smtp_port', '587'), 587)
        smtp_user = get_setting('smtp_user', '')
        smtp_pass = get_setting('smtp_password', '')
        alert_email = to_email or get_setting('alert_email', '')

        if not smtp_user or not smtp_pass or not alert_email:
            return False

        msg = MIMEMultipart()
        msg['From'] = smtp_user
        msg['To'] = alert_email
        msg['Subject'] = f"[Deboat's Favour] {subject}"
        msg.attach(MIMEText(body, 'plain'))

        server = smtplib.SMTP(smtp_host, smtp_port, timeout=10)
        server.starttls()
        server.login(smtp_user, smtp_pass)
        server.send_message(msg)
        return True
    except Exception as e:
        print(f"Email error: {e}")
        return False
    finally:
        if server is not None:
            try:
                server.quit()
            except Exception:
                pass


def calculate_loyalty_points(customer, total_amount):
    if not customer:
        return 0
    tier_multipliers = {'Bronze': 1.0, 'Silver': 1.5, 'Gold': 2.0, 'Platinum': 3.0}
    multiplier = tier_multipliers.get(customer.get('loyalty_tier', 'Bronze'), 1.0)
    return int(safe_int(total_amount, 0) * multiplier)


def get_customer_tier(total_spent):
    total_spent = safe_int(total_spent, 0)
    if total_spent >= 10000: return 'Platinum'
    if total_spent >= 5000:  return 'Gold'
    if total_spent >= 2000:  return 'Silver'
    return 'Bronze'


def get_tier_benefits(tier):
    benefits = {
        'Bronze':   {'discount': 0,  'points_multiplier': 1.0},
        'Silver':   {'discount': 5,  'points_multiplier': 1.5},
        'Gold':     {'discount': 10, 'points_multiplier': 2.0},
        'Platinum': {'discount': 15, 'points_multiplier': 3.0}
    }
    return benefits.get(tier, benefits['Bronze'])


def product_to_dict(p):
    return {
        'id': p.get('id'), 'name': p.get('name', ''), 'sku': p.get('sku', '') or '',
        'barcode': p.get('barcode', '') or '', 'category': p.get('category', '') or '',
        'subcategory': p.get('subcategory', '') or '', 'type': p.get('type', 'Both'),
        'buyPrice': p.get('buy_price', 0) or 0,
        'sellPrice': p.get('sell_price', 0) or 0, 'wsellPrice': p.get('wsell_price', 0) or 0,
        'stock': p.get('stock', 0) or 0, 'minStock': p.get('min_stock', 5) or 5,
        'maxStock': p.get('max_stock', 100) or 100,
        'unit': p.get('unit', '') or '', 'supplierId': p.get('supplier_id'),
        'weight': p.get('weight', 0) or 0,
        'location': p.get('location'), 'expiryDate': p.get('expiry_date'),
        'batchNumber': p.get('batch_number'), 'serialNumber': p.get('serial_number'),
        'reorderQuantity': p.get('reorder_quantity', 0) or 0,
        'lastRestockDate': p.get('last_restock_date'),
        'imageUrl': p.get('image_url'),
        'loyaltyPoints': p.get('loyalty_points', 1) or 1,
        'isActive': p.get('is_active', True)
    }


def customer_to_dict(c):
    cl = safe_float(c.get('credit_limit', 0), 0)
    cu = safe_float(c.get('credit_used', 0), 0)
    return {
        'id': c.get('id'), 'name': c.get('name', ''), 'phone': c.get('phone', '') or '',
        'email': c.get('email', '') or '', 'type': c.get('type', 'Retail'),
        'address': c.get('address', '') or '',
        'totalPurchases': safe_float(c.get('total_purchases', 0), 0),
        'creditLimit': cl, 'creditUsed': cu,
        'creditAvailable': max(0, cl - cu),
        'notes': c.get('notes', '') or '', 'createdDate': c.get('created_date', '') or '',
        'loyalty_points': safe_int(c.get('loyalty_points', 0), 0),
        'loyalty_tier': c.get('loyalty_tier', 'Bronze') or 'Bronze',
        'birthday': c.get('birthday'),
        'newsletter_optin': c.get('newsletter_optin', False),
        'sms_optin': c.get('sms_optin', False)
    }


def sale_to_dict(s):
    return {
        'id': s.get('id'), 'date': s.get('date'), 'customer': s.get('customer'),
        'customerId': s.get('customer_id'), 'type': s.get('type', 'Retail'),
        'subtotal': s.get('subtotal', 0), 'discount': s.get('discount', 0),
        'discountType': s.get('discount_type', 'percent'),
        'tax': safe_float(s.get('tax', 0), 0), 'total': safe_float(s.get('total', 0), 0),
        'cost': safe_float(s.get('cost', 0), 0),
        'paymentMethod': s.get('payment_method', 'Cash'),
        'amountPaid': safe_float(s.get('amount_paid', 0), 0),
        'changeDue': safe_float(s.get('change_due', 0), 0),
        'notes': s.get('notes', '') or '', 'status': s.get('status', 'Completed'),
        'items': s.get('items', []),
        'createdBy': s.get('created_by_name', '') or '',
        'loyalty_points_earned': safe_int(s.get('loyalty_points_earned', 0), 0),
        'loyalty_points_used': safe_int(s.get('loyalty_points_used', 0), 0)
    }


def abort_404():
    from flask import abort
    abort(404)


# =============================================================================
# ROUTES
# =============================================================================

@app.route('/')
def index():
    return send_from_directory('templates', 'index.html')


@app.route('/api/login', methods=['POST'])
@limiter.limit('10/minute') if HAS_LIMITER else (lambda f: f)
def login():
    data = request.json or {}
    username = data.get('username', '')
    password = data.get('password', '')
    user = users_col.find_one({'username': username})
    if user and verify_password(password, user.get('password', '')) and user.get('status') == 'Active':
        session['user_id'] = user['id']
        session['user_name'] = user['name']
        session['user_role'] = user.get('role', 'Cashier')
        users_col.update_one(
            {'id': user['id']},
            {'$set': {'last_login': datetime.utcnow().isoformat()}}
        )
        perms = user.get('permissions')
        if perms is not None and isinstance(perms, str):
            try:
                perms = json.loads(perms)
            except Exception:
                perms = None
        log_action('Login', f"User {user['name']} logged in")
        return jsonify({'ok': True, 'name': user['name'], 'role': user.get('role', 'Cashier'), 'permissions': perms, 'avatar': user.get('avatar')})
    return jsonify({'ok': False, 'error': 'Invalid credentials or inactive account'}), 401


@app.route('/api/logout', methods=['POST'])
def logout():
    if 'user_id' in session:
        log_action('Logout', f"User {session.get('user_name')} logged out")
    session.clear()
    return jsonify({'ok': True})


@app.route('/api/me')
def me():
    if 'user_id' not in session:
        return jsonify({'ok': False}), 401
    user = users_col.find_one({'id': session['user_id']})
    if not user:
        return jsonify({'ok': False}), 401
    perms = user.get('permissions')
    if isinstance(perms, str):
        try:
            perms = json.loads(perms)
        except Exception:
            perms = None
    return jsonify({
        'ok': True,
        'name': session.get('user_name'),
        'role': session.get('user_role'),
        'permissions': perms
    })


@app.route('/api/test-email', methods=['POST'])
@login_required
def test_email():
    try:
        sent = send_email_alert(
            'Test Email from Deboat\'s Favour',
            'This is a test email to confirm your SMTP settings are working correctly.',
            get_setting('alert_email')
        )
        if sent:
            return jsonify({'message': 'Email sent successfully!'})
        return jsonify({'error': 'Failed to send email. Check SMTP settings.'}), 500
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# =============================================================================
# SETTINGS
# =============================================================================

@app.route('/api/settings', methods=['GET'])
@login_required
def get_settings():
    return jsonify({
        'name': get_setting('name'),
        'address': get_setting('address'),
        'phone': get_setting('phone'),
        'email': get_setting('email'),
        'currency': get_setting('currency', '₵'),
        'lowstock': safe_int(get_setting('lowstock', '10'), 10),
        'footer': get_setting('footer'),
        'tax_rate': safe_float(get_setting('tax_rate', '0'), 0),
        'tax_name': get_setting('tax_name', 'Tax'),
        'invoice_prefix': get_setting('invoice_prefix', 'INV'),
        'theme_brand': get_setting('theme_brand', '#1a3a2a'),
        'theme_brand_mid': get_setting('theme_brand_mid', '#2d6a4f'),
        'theme_brand_light': get_setting('theme_brand_light', '#52b788'),
        'theme_accent': get_setting('theme_accent', '#f4a261'),
        'db_type': 'mongodb',
        'system_name': get_setting('system_name', "Deboat's Favour"),
        'system_tagline': get_setting('system_tagline', 'Management System'),
        'smtp_host': get_setting('smtp_host', 'smtp.gmail.com'),
        'smtp_port': get_setting('smtp_port', '587'),
        'smtp_user': get_setting('smtp_user', ''),
        'smtp_password': get_setting('smtp_password', ''),
        'alert_email': get_setting('alert_email', ''),
        'enable_audit_logs': get_setting('enable_audit_logs', 'true') == 'true',
        'enable_email_alerts': get_setting('enable_email_alerts', 'false') == 'true',
        'loyalty_enabled': get_setting('loyalty_enabled', 'true') == 'true',
        'points_to_currency_rate': get_setting('points_to_currency_rate', '100'),
        'birthday_discount': get_setting('birthday_discount', '10'),
        'points_expiry': get_setting('points_expiry', '365'),
        'silver_tier': get_setting('silver_tier', '2000'),
        'gold_tier': get_setting('gold_tier', '5000'),
        'platinum_tier': get_setting('platinum_tier', '10000'),
    })


@app.route('/api/settings', methods=['POST'])
@login_required
def save_settings():
    data = request.json or {}
    keys = [
        'name', 'address', 'phone', 'email', 'currency', 'lowstock', 'footer',
        'tax_rate', 'tax_name', 'invoice_prefix',
        'theme_brand', 'theme_brand_mid', 'theme_brand_light', 'theme_accent',
        'db_type', 'system_name', 'system_tagline',
        'smtp_host', 'smtp_port', 'smtp_user', 'smtp_password', 'alert_email',
        'enable_audit_logs', 'enable_email_alerts',
        'loyalty_enabled', 'points_to_currency_rate', 'birthday_discount',
        'points_expiry', 'silver_tier', 'gold_tier', 'platinum_tier'
    ]
    for k in keys:
        if k in data:
            set_setting(k, data[k])
    log_action('Settings Updated', f"Settings updated by {session.get('user_name')}")
    return jsonify({'ok': True})


@app.route('/api/settings/db-test', methods=['POST'])
@login_required
def test_db_connection():
    try:
        db.command('ping')
        return jsonify({'message': 'MongoDB connection is active'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# =============================================================================
# IMAGE UPLOADS
# =============================================================================

@app.route('/api/upload', methods=['POST'])
@login_required
def upload_file():
    if 'file' not in request.files:
        return jsonify({'error': 'No file part'}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No selected file'}), 400
    if not allowed_image(file.filename):
        return jsonify({'error': 'File type not allowed (png, jpg, jpeg, gif, webp)'}), 400
    filename = secure_filename(file.filename)
    unique_name = f"{uuid.uuid4().hex}_{filename}"
    file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_name))
    url = f"/uploads/{unique_name}"
    return jsonify({'ok': True, 'url': url})


@app.route('/uploads/<path:filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)


# =============================================================================
# AUDIT LOGS
# =============================================================================

@app.route('/api/audit-logs', methods=['GET'])
@login_required
def get_audit_logs():
    limit = request.args.get('limit', 100, type=int)
    user_id = request.args.get('user_id', type=int)
    action = request.args.get('action', '')

    q = {}
    if user_id:
        q['user_id'] = user_id
    if action:
        q['action'] = {'$regex': safe_regex(action), '$options': 'i'}

    logs = list(audit_col.find(q).sort('id', DESCENDING).limit(limit))
    return jsonify([{
        'id': l.get('id'),
        'timestamp': l.get('timestamp'),
        'userId': l.get('user_id'),
        'userName': l.get('user_name'),
        'action': l.get('action'),
        'details': l.get('details'),
        'ipAddress': l.get('ip_address')
    } for l in logs])


# =============================================================================
# CATEGORIES
# =============================================================================

@app.route('/api/categories', methods=['GET'])
@login_required
def get_categories():
    cats = list(categories_col.find({}).sort('name', ASCENDING))
    return jsonify([{
        'id': c['id'], 'name': c['name'],
        'description': c.get('description', ''),
        'color': c.get('color', '#2d6a4f'),
        'loyalty_points_multiplier': c.get('loyalty_points_multiplier', 1.0)
    } for c in cats])


@app.route('/api/categories', methods=['POST'])
@login_required
def add_category():
    d = request.json or {}
    name = (d.get('name') or '').strip()
    if not name:
        return jsonify({'error': 'Name required'}), 400
    # Case-insensitive uniqueness check
    if categories_col.find_one({'name': {'$regex': f'^{safe_regex(name)}$', '$options': 'i'}}):
        return jsonify({'error': 'Category already exists'}), 409
    cid = next_id('categories')
    categories_col.insert_one({
        'id': cid, 'name': name,
        'description': d.get('description', ''),
        'color': d.get('color', '#2d6a4f'),
        'loyalty_points_multiplier': safe_float(d.get('loyalty_points_multiplier', 1.0), 1.0)
    })
    log_action('Category Added', f"Added category: {name}")
    return jsonify({'id': cid, 'name': name}), 201


@app.route('/api/categories/<int:cid>', methods=['PUT'])
@login_required
def update_category(cid):
    c = categories_col.find_one({'id': cid}) or abort_404()
    d = request.json or {}
    new_name = (d.get('name', c['name']) or '').strip()
    if new_name != c['name'] and categories_col.find_one({'name': {'$regex': f'^{safe_regex(new_name)}$', '$options': 'i'}, 'id': {'$ne': cid}}):
        return jsonify({'error': 'Category name already exists'}), 409
    categories_col.update_one({'id': cid}, {'$set': {
        'name': new_name,
        'description': d.get('description', c.get('description', '')),
        'color': d.get('color', c.get('color', '#2d6a4f')),
        'loyalty_points_multiplier': safe_float(d.get('loyalty_points_multiplier', 1.0), 1.0)
    }})
    log_action('Category Updated', f"Updated category: {new_name}")
    return jsonify({'ok': True})


@app.route('/api/categories/<int:cid>', methods=['DELETE'])
@login_required
def delete_category(cid):
    c = categories_col.find_one({'id': cid}) or abort_404()
    # Prevent orphaning products that reference this category
    if products_col.find_one({'category': c['name']}):
        return jsonify({'error': 'Cannot delete category: products still reference it'}), 409
    categories_col.delete_one({'id': cid})
    log_action('Category Deleted', f"Deleted category: {c['name']}")
    return jsonify({'ok': True})


# =============================================================================
# INVENTORY
# =============================================================================

@app.route('/api/inventory', methods=['GET'])
@login_required
def get_inventory():
    q = (request.args.get('q', '') or '').lower()
    cat = request.args.get('category', '')
    query = {'is_active': True}
    if q:
        rx = {'$regex': safe_regex(q), '$options': 'i'}
        query['$or'] = [{'name': rx}, {'sku': rx}, {'barcode': rx}]
    if cat:
        query['category'] = cat
    products = list(products_col.find(query))
    return jsonify([product_to_dict(p) for p in products])


@app.route('/api/inventory', methods=['POST'])
@login_required
def add_product():
    d = request.json or {}
    if not d.get('name'):
        return jsonify({'error': 'Product name required'}), 400

    pid = next_id('products')
    barcode = d.get('barcode') or generate_barcode(pid)

    doc = {
        'id': pid,
        'name': d['name'],
        'sku': d.get('sku', ''),
        'barcode': barcode,
        'category': d.get('category', 'Other'),
        'subcategory': d.get('subcategory'),
        'type': d.get('type', 'Both'),
        'buy_price': safe_float(d.get('buyPrice', 0), 0),
        'sell_price': safe_float(d.get('sellPrice', 0), 0),
        'wsell_price': safe_float(d.get('wsellPrice', 0), 0),
        'stock': safe_int(d.get('stock', 0), 0),
        'min_stock': safe_int(d.get('minStock', 5), 5),
        'max_stock': safe_int(d.get('maxStock', 100), 100),
        'unit': d.get('unit', 'pcs'),
        'supplier_id': d.get('supplierId') or None,
        'weight': safe_float(d.get('weight', 0), 0),
        'location': d.get('location'),
        'expiry_date': d.get('expiryDate'),
        'batch_number': d.get('batchNumber'),
        'serial_number': d.get('serialNumber'),
        'reorder_quantity': safe_int(d.get('reorderQuantity', 0), 0),
        'last_restock_date': None,
        'is_active': True,
        'image_url': d.get('imageUrl') or None,
        'loyalty_points': safe_int(d.get('loyaltyPoints', 1), 1)
    }
    products_col.insert_one(doc)
    log_action('Product Added', f"Added product: {doc['name']}")
    return jsonify(product_to_dict(doc)), 201


@app.route('/api/inventory/<int:pid>', methods=['GET'])
@login_required
def get_product(pid):
    p = products_col.find_one({'id': pid, 'is_active': True}) or abort_404()
    return jsonify(product_to_dict(p))


@app.route('/api/inventory/<int:pid>', methods=['PUT'])
@login_required
def update_product(pid):
    p = products_col.find_one({'id': pid, 'is_active': True}) or abort_404()
    d = request.json or {}
    old_stock = p.get('stock', 0)
    new_stock = safe_int(d.get('stock', old_stock), old_stock)
    if new_stock < 0:
        return jsonify({'error': 'Stock cannot be negative'}), 400
    updates = {
        'name': d.get('name', p.get('name')),
        'sku': d.get('sku', p.get('sku')),
        'barcode': d.get('barcode', p.get('barcode')),
        'category': d.get('category', p.get('category')),
        'type': d.get('type', p.get('type')),
        'buy_price': safe_float(d.get('buyPrice', p.get('buy_price', 0)), 0),
        'sell_price': safe_float(d.get('sellPrice', p.get('sell_price', 0)), 0),
        'wsell_price': safe_float(d.get('wsellPrice', p.get('wsell_price', 0)), 0),
        'stock': new_stock,
        'min_stock': safe_int(d.get('minStock', p.get('min_stock', 5)), 5),
        'unit': d.get('unit', p.get('unit')),
        'supplier_id': d.get('supplierId') or None,
        'expiry_date': d.get('expiryDate'),
        'batch_number': d.get('batchNumber'),
        'location': d.get('location'),
        'image_url': d.get('imageUrl') or None,
    }
    products_col.update_one({'id': pid}, {'$set': updates})
    log_action('Product Updated', f"Updated product: {updates['name']}, stock: {old_stock} -> {new_stock}")
    p = products_col.find_one({'id': pid})
    return jsonify(product_to_dict(p))


@app.route('/api/inventory/<int:pid>', methods=['DELETE'])
@login_required
def delete_product(pid):
    p = products_col.find_one({'id': pid}) or abort_404()
    products_col.update_one({'id': pid}, {'$set': {'is_active': False}})
    log_action('Product Deleted', f"Deleted product: {p['name']}")
    return jsonify({'ok': True})


@app.route('/api/inventory/barcode/<barcode>', methods=['GET'])
@login_required
def get_product_by_barcode(barcode):
    p = products_col.find_one({'barcode': barcode, 'is_active': True})
    if not p:
        return jsonify({'error': 'Product not found'}), 404
    return jsonify(product_to_dict(p))


@app.route('/api/inventory/low-stock', methods=['GET'])
@login_required
def get_low_stock_products():
    threshold = safe_int(get_setting('lowstock', '10'), 10)
    products = list(products_col.find({
        'is_active': True,
        '$or': [
            {'$expr': {'$lte': ['$stock', '$min_stock']}},
            {'stock': {'$lte': threshold}},
            {'stock': 0}
        ]
    }))
    result = []
    for p in products:
        supp_name = None
        if p.get('supplier_id'):
            s = suppliers_col.find_one({'id': p['supplier_id']})
            supp_name = s['name'] if s else None
        result.append({
            'id': p['id'], 'name': p['name'], 'sku': p.get('sku'),
            'stock': p.get('stock', 0), 'min_stock': p.get('min_stock', 0),
            'reorder_quantity': p.get('reorder_quantity', 0),
            'supplier_id': p.get('supplier_id'),
            'supplier_name': supp_name
        })
    return jsonify(result)


@app.route('/api/inventory/generate-barcode', methods=['POST'])
@login_required
def generate_product_barcode():
    data = request.json or {}
    product_id = data.get('product_id')
    if not product_id:
        return jsonify({'error': 'Product ID required'}), 400
    product = products_col.find_one({'id': product_id}) or abort_404()
    barcode = generate_barcode(product['id'])
    existing = products_col.find_one({'barcode': barcode, 'id': {'$ne': product['id']}})
    if existing:
        suffix = str(random.randint(10, 99))
        barcode = generate_barcode(product['id'])[:12] + suffix + str(random.randint(0, 9))
    products_col.update_one({'id': product_id}, {'$set': {'barcode': barcode}})
    log_action('Barcode Generated', f"Generated barcode for {product['name']}: {barcode}")
    return jsonify({'ok': True, 'barcode': barcode})


@app.route('/api/inventory/bulk-generate-barcodes', methods=['POST'])
@login_required
def bulk_generate_barcodes():
    products = list(products_col.find({
        'is_active': True,
        '$or': [{'barcode': None}, {'barcode': ''}, {'barcode': {'$exists': False}}]
    }))
    generated = 0
    for product in products:
        barcode = generate_barcode(product['id'])
        existing = products_col.find_one({'barcode': barcode, 'id': {'$ne': product['id']}})
        if existing:
            suffix = str(random.randint(10, 99))
            barcode = generate_barcode(product['id'])[:12] + suffix + str(random.randint(0, 9))
        products_col.update_one({'id': product['id']}, {'$set': {'barcode': barcode}})
        generated += 1
    log_action('Bulk Barcode Generation', f"Generated {generated} barcodes")
    return jsonify({'ok': True, 'generated': generated})


# =============================================================================
# CUSTOMERS
# =============================================================================

@app.route('/api/customers', methods=['GET'])
@login_required
def get_customers():
    q = (request.args.get('q', '') or '').lower()
    query = {}
    if q:
        rx = {'$regex': safe_regex(q), '$options': 'i'}
        query['$or'] = [{'name': rx}, {'phone': rx}]
    customers = list(customers_col.find(query))
    return jsonify([customer_to_dict(c) for c in customers])


@app.route('/api/customers', methods=['POST'])
@login_required
def add_customer():
    d = request.json or {}
    if not d.get('name'):
        return jsonify({'error': 'Customer name required'}), 400
    cid = next_id('customers')
    doc = {
        'id': cid,
        'name': d['name'],
        'phone': d.get('phone', ''),
        'email': d.get('email', ''),
        'type': d.get('type', 'Retail'),
        'address': d.get('address', ''),
        'total_purchases': 0,
        'credit_limit': safe_float(d.get('creditLimit', 0), 0),
        'credit_used': 0,
        'notes': d.get('notes', ''),
        'created_date': date.today().isoformat(),
        'loyalty_points': 0,
        'loyalty_tier': 'Bronze',
        'birthday': d.get('birthday'),
        'last_purchase_date': None,
        'total_visits': 0,
        'preferred_payment': 'Cash',
        'newsletter_optin': d.get('newsletter_optin', False),
        'sms_optin': d.get('sms_optin', False),
        'tags': None
    }
    customers_col.insert_one(doc)
    log_action('Customer Added', f"Added customer: {doc['name']}")
    return jsonify(customer_to_dict(doc)), 201


@app.route('/api/customers/<int:cid>', methods=['GET'])
@login_required
def get_customer(cid):
    c = customers_col.find_one({'id': cid}) or abort_404()
    data = customer_to_dict(c)
    sales = list(sales_col.find({'customer_id': cid}).sort('id', DESCENDING))
    data['purchases'] = [sale_to_dict(s) for s in sales]
    return jsonify(data)


@app.route('/api/customers/<int:cid>', methods=['PUT'])
@login_required
def update_customer(cid):
    c = customers_col.find_one({'id': cid}) or abort_404()
    d = request.json or {}
    updates = {
        'name': d.get('name', c.get('name')),
        'phone': d.get('phone', c.get('phone')),
        'email': d.get('email', c.get('email')),
        'type': d.get('type', c.get('type')),
        'address': d.get('address', c.get('address')),
        'credit_limit': safe_float(d.get('creditLimit', c.get('credit_limit', 0)), 0),
        'notes': d.get('notes', c.get('notes')),
        'birthday': d.get('birthday', c.get('birthday')),
        'newsletter_optin': d.get('newsletter_optin', c.get('newsletter_optin', False)),
        'sms_optin': d.get('sms_optin', c.get('sms_optin', False))
    }
    customers_col.update_one({'id': cid}, {'$set': updates})
    log_action('Customer Updated', f"Updated customer: {updates['name']}")
    c = customers_col.find_one({'id': cid})
    return jsonify(customer_to_dict(c))


@app.route('/api/customers/<int:cid>', methods=['DELETE'])
@login_required
def delete_customer(cid):
    c = customers_col.find_one({'id': cid}) or abort_404()
    customers_col.delete_one({'id': cid})
    log_action('Customer Deleted', f"Deleted customer: {c['name']}")
    return jsonify({'ok': True})


@app.route('/api/customers/<int:cid>/pay-credit', methods=['POST'])
@login_required
def pay_credit(cid):
    c = customers_col.find_one({'id': cid}) or abort_404()
    d = request.json or {}
    amount = safe_float(d.get('amount', 0), 0)
    if amount <= 0:
        return jsonify({'error': 'Invalid amount'}), 400
    new_credit = max(0, (c.get('credit_used', 0) or 0) - amount)
    customers_col.update_one({'id': cid}, {'$set': {'credit_used': new_credit}})
    log_action('Credit Payment', f"Customer {c['name']} paid {amount} credit")
    c = customers_col.find_one({'id': cid})
    return jsonify(customer_to_dict(c))


@app.route('/api/customers/<int:cid>/loyalty', methods=['GET'])
@login_required
def get_customer_loyalty(cid):
    customer = customers_col.find_one({'id': cid}) or abort_404()
    transactions = list(loyalty_tx_col.find({'customer_id': cid}).sort('id', DESCENDING).limit(20))
    points = safe_int(customer.get('loyalty_points', 0), 0)
    rewards = list(loyalty_rw_col.find({
        'is_active': True,
        'points_required': {'$lte': points}
    }))
    return jsonify({
        'points': points,
        'tier': customer.get('loyalty_tier', 'Bronze'),
        'tier_benefits': get_tier_benefits(customer.get('loyalty_tier', 'Bronze')),
        'transactions': [{
            'id': t['id'], 'points_earned': t.get('points_earned', 0),
            'points_used': t.get('points_used', 0),
            'transaction_type': t.get('transaction_type'),
            'description': t.get('description'), 'date': t.get('date'),
            'expiry_date': t.get('expiry_date')
        } for t in transactions],
        'available_rewards': [{
            'id': r['id'], 'name': r['name'], 'description': r.get('description'),
            'points_required': r.get('points_required'),
            'reward_type': r.get('reward_type'),
            'discount_value': r.get('discount_value', 0)
        } for r in rewards]
    })


@app.route('/api/customers/<int:cid>/redeem', methods=['POST'])
@login_required
def redeem_loyalty_points(cid):
    data = request.json or {}
    points_to_use = safe_int(data.get('points', 0), 0)
    sale_id = data.get('sale_id')  # optional: link redemption to a sale
    customer = customers_col.find_one({'id': cid}) or abort_404()
    if points_to_use <= 0:
        return jsonify({'error': 'Invalid redemption request'}), 400
    if (customer.get('loyalty_points', 0) or 0) < points_to_use:
        return jsonify({'error': 'Insufficient points'}), 400
    discount_value = points_to_use / 100.0
    new_points = customer['loyalty_points'] - points_to_use
    customers_col.update_one({'id': cid}, {'$set': {'loyalty_points': new_points}})
    loyalty_tx_col.insert_one({
        'id': next_id('loyalty_transactions'),
        'customer_id': cid,
        'sale_id': sale_id,
        'points_earned': 0,
        'points_used': points_to_use,
        'transaction_type': 'redeem',
        'description': f"Redeemed {points_to_use} points for ₵{discount_value:.2f} discount",
        'date': date.today().isoformat(),
        'expiry_date': None
    })
    return jsonify({
        'ok': True,
        'remaining_points': new_points,
        'discount_value': discount_value
    })


@app.route('/api/customers/loyalty-tier-update', methods=['POST'])
@login_required
def update_loyalty_tiers():
    customers = list(customers_col.find({}))
    updated = 0
    for c in customers:
        new_tier = get_customer_tier(c.get('total_purchases', 0) or 0)
        if c.get('loyalty_tier') != new_tier:
            customers_col.update_one({'id': c['id']}, {'$set': {'loyalty_tier': new_tier}})
            updated += 1
    log_action('Loyalty Tier Update', f"Updated {updated} customers")
    return jsonify({'ok': True, 'updated': updated})


# =============================================================================
# SALES
# =============================================================================

@app.route('/api/sales', methods=['GET'])
@login_required
def get_sales():
    q = (request.args.get('q', '') or '').lower()
    date_from = request.args.get('date_from', '')
    date_to = request.args.get('date_to', '')
    sale_type = request.args.get('type', '')
    status = request.args.get('status', '')

    query = {}
    if q:
        or_conditions = [
            {'customer': {'$regex': safe_regex(q), '$options': 'i'}},
        ]
        # Numeric id match
        try:
            or_conditions.append({'id': int(q)})
        except ValueError:
            pass
        query['$or'] = or_conditions
    date_q = {}
    if date_from:
        date_q['$gte'] = date_from
    if date_to:
        date_q['$lte'] = date_to
    if date_q:
        query['date'] = date_q
    if sale_type:
        query['type'] = sale_type
    if status:
        query['status'] = status

    sales = list(sales_col.find(query).sort('id', DESCENDING))
    result = []
    prefix = get_setting('invoice_prefix', 'INV')
    for s in sales:
        d = sale_to_dict(s)
        d['invoiceNumber'] = f"{prefix}-{s['id']:05d}"
        result.append(d)
    return jsonify(result)


@app.route('/api/sales', methods=['POST'])
@login_required
def create_sale():
    data = request.json or {}
    items = data.get('items', [])
    if not items:
        return jsonify({'error': 'No items in sale'}), 400

    # ---- Validate and reserve stock atomically (prevents overselling) ----
    reserved = []
    for item in items:
        pid = item.get('productId')
        qty = safe_int(item.get('qty', 0), 0)
        if qty <= 0:
            # restore any already-reserved stock
            for r in reserved:
                products_col.update_one({'id': r['productId']}, {'$inc': {'stock': r['qty']}})
            return jsonify({'error': f'Invalid quantity for product {pid}'}), 400
        p = products_col.find_one_and_update(
            {'id': pid, 'is_active': True, 'stock': {'$gte': qty}},
            {'$inc': {'stock': -qty}},
            return_document=ReturnDocument.AFTER
        )
        if not p:
            # restore previously reserved stock
            for r in reserved:
                products_col.update_one({'id': r['productId']}, {'$inc': {'stock': r['qty']}})
            return jsonify({'error': f'Insufficient stock for product {pid}'}), 400
        reserved.append({'productId': pid, 'qty': qty})

    # ---- Calculate totals ----
    subtotal = sum(safe_float(i.get('price', 0)) * safe_int(i.get('qty', 0)) for i in items)
    discount_type = data.get('discountType', 'percent')
    discount = safe_float(data.get('discount', 0), 0)
    tax_rate = safe_float(data.get('tax', 0), 0)
    payment_method = data.get('paymentMethod', 'Cash')
    customer_id = data.get('customerId')

    # Loyalty points discount (additional fixed discount)
    loyalty_points_used = safe_int(data.get('loyaltyPointsUsed', 0), 0)
    loyalty_discount_value = 0.0
    cust = None
    if customer_id:
        cust = customers_col.find_one({'id': customer_id})

    if loyalty_points_used > 0 and cust:
        available = cust.get('loyalty_points', 0) or 0
        if available >= loyalty_points_used:
            loyalty_discount_value = loyalty_points_used / 100.0
        else:
            # restore reserved stock
            for r in reserved:
                products_col.update_one({'id': r['productId']}, {'$inc': {'stock': r['qty']}})
            return jsonify({'error': 'Insufficient loyalty points'}), 400

    if discount_type == 'fixed':
        after_discount = max(0, subtotal - discount - loyalty_discount_value)
    else:
        after_discount = max(0, subtotal * (1 - discount / 100) - loyalty_discount_value)

    tax_amount = after_discount * (tax_rate / 100)
    total = after_discount + tax_amount
    cost = sum(safe_float(i.get('cost', 0)) * safe_int(i.get('qty', 0)) for i in items)

    amount_paid = safe_float(data.get('amountPaid', total), total)
    change_due = max(0, amount_paid - total)
    sale_status = data.get('status', 'Completed')

    # ---- Customer stats & loyalty points ----
    points_earned = 0
    if cust:
        new_total = (cust.get('total_purchases', 0) or 0) + total
        new_visits = (cust.get('total_visits', 0) or 0) + 1
        points_earned = calculate_loyalty_points(cust, total)
        new_points = (cust.get('loyalty_points', 0) or 0) + points_earned - loyalty_points_used
        new_tier = get_customer_tier(new_total)
        customers_col.update_one({'id': customer_id}, {'$set': {
            'total_purchases': new_total,
            'total_visits': new_visits,
            'last_purchase_date': date.today().isoformat(),
            'loyalty_points': new_points,
            'loyalty_tier': new_tier
        }})

    # ---- Persist sale ----
    sid = next_id('sales')
    sale_doc = {
        'id': sid,
        'date': date.today().isoformat(),
        'customer': cust['name'] if cust else 'Walk-in',
        'customer_id': customer_id,
        'type': data.get('type', 'Retail'),
        'subtotal': subtotal,
        'discount': discount,
        'discount_type': discount_type,
        'tax': tax_amount,
        'total': total,
        'cost': cost,
        'payment_method': payment_method,
        'amount_paid': amount_paid,
        'change_due': change_due,
        'notes': data.get('notes', ''),
        'items': items,
        'status': sale_status,
        'created_by': session.get('user_id'),
        'created_by_name': session.get('user_name', 'Unknown'),
        'loyalty_points_earned': points_earned,
        'loyalty_points_used': loyalty_points_used,
        'customer_phone': cust.get('phone') if cust else None,
        'device_id': request.headers.get('X-Device-ID'),
        'cashier_shift': 'Day',
        'sale_session_id': None
    }
    sales_col.insert_one(sale_doc)

    # Record loyalty earn transaction linked to this sale
    if points_earned > 0 and cust:
        loyalty_tx_col.insert_one({
            'id': next_id('loyalty_transactions'),
            'customer_id': customer_id,
            'sale_id': sid,
            'points_earned': points_earned,
            'points_used': 0,
            'transaction_type': 'earn',
            'description': f"Purchase - {points_earned} points earned",
            'date': date.today().isoformat(),
            'expiry_date': (datetime.now() + timedelta(days=365)).isoformat()
        })

    # Record loyalty redeem transaction linked to this sale (if points were used)
    if loyalty_points_used > 0 and cust:
        loyalty_tx_col.update_one(
            {'customer_id': customer_id, 'sale_id': None, 'transaction_type': 'redeem',
             'points_used': loyalty_points_used, 'date': date.today().isoformat()},
            {'$set': {'sale_id': sid}}
        )

    log_action('Sale Completed', f"Sale #{sid} for {sale_doc['customer']}, total {total}")

    result = sale_to_dict(sale_doc)
    prefix = get_setting('invoice_prefix', 'INV')
    result['invoiceNumber'] = f"{prefix}-{sid:05d}"
    return jsonify(result), 201


@app.route('/api/sales/<int:sid>', methods=['GET'])
@login_required
def get_sale(sid):
    s = sales_col.find_one({'id': sid}) or abort_404()
    result = sale_to_dict(s)
    prefix = get_setting('invoice_prefix', 'INV')
    result['invoiceNumber'] = f"{prefix}-{sid:05d}"
    return jsonify(result)


@app.route('/api/sales/<int:sid>/void', methods=['POST'])
@login_required
def void_sale(sid):
    s = sales_col.find_one({'id': sid}) or abort_404()
    if s.get('status') == 'Voided':
        return jsonify({'error': 'Already voided'}), 400
    for item in s.get('items', []):
        products_col.update_one(
            {'id': item.get('productId')},
            {'$inc': {'stock': safe_int(item.get('qty', 0), 0)}}
        )
    # Reverse customer stats & loyalty
    cust_id = s.get('customer_id')
    if cust_id:
        cust = customers_col.find_one({'id': cust_id})
        if cust:
            total = safe_float(s.get('total', 0), 0)
            new_total = max(0, (cust.get('total_purchases', 0) or 0) - total)
            new_visits = max(0, (cust.get('total_visits', 0) or 0) - 1)
            points_earned = safe_int(s.get('loyalty_points_earned', 0), 0)
            points_used = safe_int(s.get('loyalty_points_used', 0), 0)
            new_points = max(0, (cust.get('loyalty_points', 0) or 0) - points_earned + points_used)
            new_tier = get_customer_tier(new_total)
            customers_col.update_one({'id': cust_id}, {'$set': {
                'total_purchases': new_total,
                'total_visits': new_visits,
                'loyalty_points': new_points,
                'loyalty_tier': new_tier
            }})
    sales_col.update_one({'id': sid}, {'$set': {'status': 'Voided'}})
    log_action('Sale Voided', f"Sale #{sid} voided by {session.get('user_name')}")
    return jsonify({'ok': True})


@app.route('/api/sales/<int:sid>/edit-receipt', methods=['PUT'])
@login_required
def edit_receipt(sid):
    s = sales_col.find_one({'id': sid}) or abort_404()
    d = request.json or {}
    updates = {}
    if 'customer' in d: updates['customer'] = d['customer']
    if 'notes' in d: updates['notes'] = d['notes']
    if 'payment_method' in d: updates['payment_method'] = d['payment_method']
    if 'amount_paid' in d:
        updates['amount_paid'] = safe_float(d['amount_paid'], 0)
        updates['change_due'] = max(0, updates['amount_paid'] - safe_float(s.get('total', 0), 0))
    if updates:
        sales_col.update_one({'id': sid}, {'$set': updates})
    log_action('Receipt Edited', f"Receipt #{sid} edited by {session.get('user_name')}")
    s = sales_col.find_one({'id': sid})
    return jsonify(sale_to_dict(s))


# =============================================================================
# SUSPENDED SALES
# =============================================================================

def suspended_to_dict(s):
    return {
        'id': s['id'], 'date': s.get('date'), 'customer': s.get('customer', 'Walk-in'),
        'customerId': s.get('customer_id'), 'type': s.get('type', 'Retail'),
        'subtotal': s.get('subtotal', 0), 'discount': s.get('discount', 0),
        'discountType': s.get('discount_type', 'percent'),
        'tax': s.get('tax', 0), 'total': s.get('total', 0), 'cost': s.get('cost', 0),
        'paymentMethod': s.get('payment_method', 'Cash'),
        'amountPaid': s.get('amount_paid', 0), 'changeDue': s.get('change_due', 0),
        'notes': s.get('notes', ''), 'customerName': s.get('customer_name', ''),
        'items': s.get('items', []),
        'createdBy': s.get('created_by_name', ''),
        'createdAt': s.get('created_at', ''),
        'resume_code': s.get('resume_code', '')
    }


@app.route('/api/suspended-sales', methods=['GET'])
@login_required
def get_suspended_sales():
    items = list(suspended_col.find({}).sort('id', DESCENDING))
    return jsonify([suspended_to_dict(s) for s in items])


@app.route('/api/suspended-sales', methods=['POST'])
@login_required
def suspend_sale():
    d = request.json or {}
    items = d.get('items', [])
    if not items:
        return jsonify({'error': 'No items to suspend'}), 400

    subtotal = sum(safe_float(i.get('price', 0)) * safe_int(i.get('qty', 0)) for i in items)
    discount_type = d.get('discountType', 'percent')
    discount = safe_float(d.get('discount', 0), 0)
    tax_rate = safe_float(d.get('tax', 0), 0)

    if discount_type == 'fixed':
        after_discount = max(0, subtotal - discount)
    else:
        after_discount = subtotal * (1 - discount / 100)
    tax_amount = after_discount * (tax_rate / 100)
    total = after_discount + tax_amount
    cost = sum(safe_float(i.get('cost', 0)) * safe_int(i.get('qty', 0)) for i in items)

    sid = next_id('suspended_sales')
    suspended_col.insert_one({
        'id': sid,
        'date': date.today().isoformat(),
        'customer': d.get('customer', 'Walk-in'),
        'customer_id': d.get('customerId'),
        'type': d.get('type', 'Retail'),
        'subtotal': subtotal, 'discount': discount, 'discount_type': discount_type,
        'tax': tax_amount, 'total': total, 'cost': cost,
        'payment_method': d.get('paymentMethod', 'Cash'),
        'amount_paid': safe_float(d.get('amountPaid', 0), 0),
        'change_due': safe_float(d.get('changeDue', 0), 0),
        'notes': d.get('notes', ''),
        'items': items,
        'customer_name': d.get('customerName', 'Walk-in'),
        'created_by': session.get('user_id'),
        'created_by_name': session.get('user_name', 'Unknown'),
        'created_at': datetime.utcnow().isoformat(),
        'device_id': request.headers.get('X-Device-ID'),
        'resume_code': generate_resume_code()
    })
    log_action('Sale Suspended', f"Sale suspended, items: {len(items)}")
    return jsonify({'ok': True, 'id': sid}), 201


@app.route('/api/suspended-sales/<int:sid>', methods=['GET'])
@login_required
def get_suspended_sale(sid):
    s = suspended_col.find_one({'id': sid}) or abort_404()
    return jsonify(suspended_to_dict(s))


@app.route('/api/suspended-sales/<int:sid>', methods=['DELETE'])
@login_required
def delete_suspended_sale(sid):
    s = suspended_col.find_one({'id': sid}) or abort_404()
    suspended_col.delete_one({'id': sid})
    log_action('Suspended Sale Deleted', f"Deleted suspended sale #{sid}")
    return jsonify({'ok': True})


@app.route('/api/suspended-sales/<int:sid>/resume', methods=['POST'])
@login_required
def resume_suspended_sale(sid):
    """Convert a suspended sale into a completed sale (deducts stock, creates sale record)."""
    s = suspended_col.find_one({'id': sid}) or abort_404()
    items = s.get('items', [])
    if not items:
        return jsonify({'error': 'No items to resume'}), 400

    # Reserve stock atomically (same oversell protection as create_sale)
    reserved = []
    for item in items:
        pid = item.get('productId')
        qty = safe_int(item.get('qty', 0), 0)
        if qty <= 0:
            for r in reserved:
                products_col.update_one({'id': r['productId']}, {'$inc': {'stock': r['qty']}})
            return jsonify({'error': f'Invalid quantity for product {pid}'}), 400
        p = products_col.find_one_and_update(
            {'id': pid, 'is_active': True, 'stock': {'$gte': qty}},
            {'$inc': {'stock': -qty}},
            return_document=ReturnDocument.AFTER
        )
        if not p:
            for r in reserved:
                products_col.update_one({'id': r['productId']}, {'$inc': {'stock': r['qty']}})
            return jsonify({'error': f'Insufficient stock for product {pid}'}), 400
        reserved.append({'productId': pid, 'qty': qty})

    new_sale = {
        'id': next_id('sales'),
        'date': s.get('date', date.today().isoformat()),
        'customer': s.get('customer', 'Walk-in'),
        'customer_id': s.get('customer_id'),
        'type': s.get('type', 'Retail'),
        'subtotal': safe_float(s.get('subtotal', 0), 0),
        'discount': safe_float(s.get('discount', 0), 0),
        'discount_type': s.get('discount_type', 'percent'),
        'tax': safe_float(s.get('tax', 0), 0),
        'total': safe_float(s.get('total', 0), 0),
        'cost': safe_float(s.get('cost', 0), 0),
        'payment_method': s.get('payment_method', 'Cash'),
        'amount_paid': safe_float(s.get('amount_paid', 0), 0),
        'change_due': safe_float(s.get('change_due', 0), 0),
        'notes': s.get('notes', ''),
        'items': items,
        'status': 'Completed',
        'created_by': session.get('user_id'),
        'created_by_name': session.get('user_name', 'Unknown'),
        'loyalty_points_earned': 0,
        'loyalty_points_used': 0,
        'customer_phone': None,
        'device_id': request.headers.get('X-Device-ID'),
        'cashier_shift': 'Day',
        'sale_session_id': None,
        'resumed_from_suspended': sid
    }
    sales_col.insert_one(new_sale)

    # Customer stats & loyalty (walk-in if no customer)
    cust = None
    if s.get('customer_id'):
        cust = customers_col.find_one({'id': s.get('customer_id')})
        if cust:
            new_total = (cust.get('total_purchases', 0) or 0) + new_sale['total']
            new_visits = (cust.get('total_visits', 0) or 0) + 1
            points_earned = calculate_loyalty_points(cust, new_sale['total'])
            new_points = (cust.get('loyalty_points', 0) or 0) + points_earned
            new_tier = get_customer_tier(new_total)
            customers_col.update_one({'id': s['customer_id']}, {'$set': {
                'total_purchases': new_total,
                'total_visits': new_visits,
                'last_purchase_date': date.today().isoformat(),
                'loyalty_points': new_points,
                'loyalty_tier': new_tier
            }})
            if points_earned > 0:
                loyalty_tx_col.insert_one({
                    'id': next_id('loyalty_transactions'),
                    'customer_id': s['customer_id'],
                    'sale_id': new_sale['id'],
                    'points_earned': points_earned,
                    'points_used': 0,
                    'transaction_type': 'earn',
                    'description': f"Purchase (resumed) - {points_earned} points earned",
                    'date': date.today().isoformat(),
                    'expiry_date': (datetime.now() + timedelta(days=365)).isoformat()
                })

    # Remove the suspended sale
    suspended_col.delete_one({'id': sid})
    log_action('Sale Resumed', f"Suspended sale #{sid} resumed as sale #{new_sale['id']}")
    result = sale_to_dict(new_sale)
    prefix = get_setting('invoice_prefix', 'INV')
    result['invoiceNumber'] = f"{prefix}-{new_sale['id']:05d}"
    return jsonify(result), 201


# =============================================================================
# REPORTS
# =============================================================================

@app.route('/api/reports/sales-summary', methods=['GET'])
@login_required
def report_sales_summary():
    date_from = request.args.get('date_from', (date.today() - timedelta(days=30)).isoformat())
    date_to = request.args.get('date_to', date.today().isoformat())
    sales = list(sales_col.find({
        'date': {'$gte': date_from, '$lte': date_to},
        'status': {'$ne': 'Voided'}
    }).sort('date', ASCENDING))

    by_day = {}
    for s in sales:
        d = s.get('date')
        if d not in by_day:
            by_day[d] = {'date': d, 'count': 0, 'revenue': 0, 'cost': 0, 'profit': 0}
        by_day[d]['count'] += 1
        by_day[d]['revenue'] += safe_float(s.get('total', 0), 0)
        by_day[d]['cost'] += safe_float(s.get('cost', 0), 0)
        by_day[d]['profit'] += (safe_float(s.get('total', 0), 0) - safe_float(s.get('cost', 0), 0))

    return jsonify({
        'rows': list(by_day.values()),
        'total_rev': sum(safe_float(s.get('total', 0), 0) for s in sales),
        'total_cost': sum(safe_float(s.get('cost', 0), 0) for s in sales),
        'total_count': len(sales),
    })


@app.route('/api/reports/inventory-valuation', methods=['GET'])
@login_required
def report_inventory_valuation():
    products = list(products_col.find({'is_active': True}))
    rows = []
    for p in products:
        bp = safe_float(p.get('buy_price', 0), 0)
        sp = safe_float(p.get('sell_price', 0), 0)
        st = safe_int(p.get('stock', 0), 0)
        rows.append({
            'id': p['id'], 'name': p['name'], 'category': p.get('category'),
            'stock': st, 'buyPrice': bp, 'sellPrice': sp,
            'costValue': round(st * bp, 2),
            'sellValue': round(st * sp, 2),
            'potentialProfit': round(st * (sp - bp), 2),
        })
    total_cost_val = sum(r['costValue'] for r in rows)
    total_sell_val = sum(r['sellValue'] for r in rows)
    return jsonify({
        'rows': rows,
        'totalCostValue': total_cost_val,
        'totalSellValue': total_sell_val,
        'totalPotentialProfit': total_sell_val - total_cost_val,
    })


@app.route('/api/reports/expense-summary', methods=['GET'])
@login_required
def report_expense_summary():
    date_from = request.args.get('date_from', (date.today() - timedelta(days=30)).isoformat())
    date_to = request.args.get('date_to', date.today().isoformat())
    expenses = list(expenses_col.find({
        'date': {'$gte': date_from, '$lte': date_to}
    }).sort('date', ASCENDING))

    by_cat = {}
    for e in expenses:
        cat = e.get('category')
        if cat not in by_cat:
            by_cat[cat] = {'category': cat, 'count': 0, 'total': 0}
        by_cat[cat]['count'] += 1
        by_cat[cat]['total'] += safe_float(e.get('amount', 0), 0)

    return jsonify({
        'rows': [{
            'id': e['id'], 'date': e.get('date'), 'category': e.get('category'),
            'description': e.get('description'), 'amount': safe_float(e.get('amount', 0), 0),
            'paymentMethod': e.get('payment_method')
        } for e in expenses],
        'byCategory': list(by_cat.values()),
        'total': sum(safe_float(e.get('amount', 0), 0) for e in expenses),
    })


@app.route('/api/reports/profit-loss', methods=['GET'])
@login_required
def report_profit_loss():
    date_from = request.args.get('date_from', (date.today() - timedelta(days=30)).isoformat())
    date_to = request.args.get('date_to', date.today().isoformat())
    sales = list(sales_col.find({'date': {'$gte': date_from, '$lte': date_to}, 'status': {'$ne': 'Voided'}}))
    expenses = list(expenses_col.find({'date': {'$gte': date_from, '$lte': date_to}}))

    revenue = sum(safe_float(s.get('total', 0), 0) for s in sales)
    cogs = sum(safe_float(s.get('cost', 0), 0) for s in sales)
    gross_profit = revenue - cogs
    total_exp = sum(safe_float(e.get('amount', 0), 0) for e in expenses)
    net_profit = gross_profit - total_exp

    return jsonify({
        'dateFrom': date_from, 'dateTo': date_to,
        'revenue': revenue, 'cogs': cogs, 'grossProfit': gross_profit,
        'grossMargin': (gross_profit / revenue * 100) if revenue else 0,
        'expenses': total_exp, 'netProfit': net_profit,
        'netMargin': (net_profit / revenue * 100) if revenue else 0,
        'salesCount': len(sales),
        'expenseBreakdown': [{
            'date': e.get('date'), 'category': e.get('category'),
            'description': e.get('description'), 'amount': safe_float(e.get('amount', 0), 0)
        } for e in expenses],
    })


@app.route('/api/reports/loyalty-summary', methods=['GET'])
@login_required
def report_loyalty_summary():
    customers = list(customers_col.find({}))
    total_points = sum(safe_int(c.get('loyalty_points', 0), 0) for c in customers)
    tier_counts = {'Bronze': 0, 'Silver': 0, 'Gold': 0, 'Platinum': 0}
    tier_spending = {'Bronze': 0, 'Silver': 0, 'Gold': 0, 'Platinum': 0}
    for c in customers:
        tier = c.get('loyalty_tier', 'Bronze') or 'Bronze'
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        tier_spending[tier] = tier_spending.get(tier, 0) + safe_float(c.get('total_purchases', 0), 0)

    redemptions = list(loyalty_tx_col.find({'transaction_type': 'redeem'}).sort('id', DESCENDING).limit(20))
    out = []
    for r in redemptions:
        cust = customers_col.find_one({'id': r.get('customer_id')})
        out.append({
            'customer': cust['name'] if cust else 'Unknown',
            'points_used': r.get('points_used', 0),
            'description': r.get('description'),
            'date': r.get('date')
        })
    return jsonify({
        'total_customers': len(customers),
        'total_points': total_points,
        'tier_distribution': tier_counts,
        'tier_spending': tier_spending,
        'recent_redemptions': out
    })


@app.route('/api/reports/sales-performance', methods=['GET'])
@login_required
def report_sales_performance():
    date_from = request.args.get('date_from', (date.today() - timedelta(days=30)).isoformat())
    date_to = request.args.get('date_to', date.today().isoformat())
    sales = list(sales_col.find({'date': {'$gte': date_from, '$lte': date_to}, 'status': {'$ne': 'Voided'}}))

    staff_sales = {}
    for s in sales:
        staff = s.get('created_by_name') or 'Unknown'
        if staff not in staff_sales:
            staff_sales[staff] = {'total': 0, 'count': 0, 'items': 0}
        staff_sales[staff]['total'] += safe_float(s.get('total', 0), 0)
        staff_sales[staff]['count'] += 1
        staff_sales[staff]['items'] += sum(safe_int(i.get('qty', 0), 0) for i in s.get('items', []))

    day_sales = {}
    for s in sales:
        d = s.get('date')
        if d:
            day_sales[d] = day_sales.get(d, 0) + safe_float(s.get('total', 0), 0)
    top_days = sorted(day_sales.items(), key=lambda x: x[1], reverse=True)[:7]

    return jsonify({
        'total_sales': len(sales),
        'total_revenue': sum(safe_float(s.get('total', 0), 0) for s in sales),
        'average_sale': sum(safe_float(s.get('total', 0), 0) for s in sales) / len(sales) if sales else 0,
        'staff_performance': [{
            'staff': staff, 'total_sales': data['total'],
            'transaction_count': data['count'], 'items_sold': data['items'],
            'avg_transaction': data['total'] / data['count'] if data['count'] > 0 else 0
        } for staff, data in staff_sales.items()],
        'top_selling_days': [{'date': d, 'revenue': amt} for d, amt in top_days],
        'hourly_pattern': [{'hour': 12, 'revenue': sum(safe_float(s.get('total', 0), 0) for s in sales)}]
    })


@app.route('/api/reports/advanced-analytics', methods=['GET'])
@login_required
def advanced_analytics():
    sales_data = list(sales_col.find({'status': {'$ne': 'Voided'}}).sort('date', ASCENDING))
    daily_sales = {}
    for s in sales_data:
        d = s.get('date')
        if d:
            daily_sales[d] = daily_sales.get(d, 0) + safe_float(s.get('total', 0), 0)
    sorted_dates = sorted(daily_sales.keys())
    # Forecast based on the last 7 days with actual sales, not first-100 docs
    recent_values = [daily_sales[d] for d in sorted_dates[-7:]] if sorted_dates else []
    forecast = sum(recent_values) / len(recent_values) if recent_values else 0

    customers = list(customers_col.find({}))
    returning = sum(1 for c in customers if (c.get('total_visits', 0) or 0) > 1)
    retention_rate = (returning / len(customers) * 100) if customers else 0

    # Product associations: use all sales (not capped at 100) but bound pairwise work
    product_pairs = {}
    for s in sales_data:
        pids = [i.get('productId') for i in s.get('items', []) if i.get('productId')]
        for i in range(len(pids)):
            for j in range(i + 1, len(pids)):
                key = tuple(sorted([pids[i], pids[j]]))
                product_pairs[key] = product_pairs.get(key, 0) + 1

    associations = []
    for pair, freq in sorted(product_pairs.items(), key=lambda x: x[1], reverse=True)[:10]:
        p1 = products_col.find_one({'id': pair[0]})
        p2 = products_col.find_one({'id': pair[1]})
        if p1 and p2:
            associations.append({'products': [p1['name'], p2['name']], 'frequency': freq})

    # Predicted stockouts based on last 30 days of sales velocity
    cutoff = (date.today() - timedelta(days=30)).isoformat()
    recent_sales = [s for s in sales_data if s.get('date', '') >= cutoff]
    predicted_stockouts = []
    for p in products_col.find({'is_active': True}):
        stock = safe_int(p.get('stock', 0), 0)
        if stock > 0:
            total_sold = 0
            for s in recent_sales:
                for item in s.get('items', []):
                    if item.get('productId') == p['id']:
                        total_sold += safe_int(item.get('qty', 0), 0)
            days = len(set(s.get('date') for s in recent_sales if s.get('date'))) or 30
            velocity = total_sold / days if days else 0
            if velocity > 0:
                days_to_empty = int(stock / velocity)
                if days_to_empty < 7:
                    predicted_stockouts.append({
                        'product_id': p['id'], 'product_name': p['name'],
                        'current_stock': stock,
                        'days_until_empty': days_to_empty
                    })

    return jsonify({
        'sales_forecast': {
            'daily_forecast': forecast,
            'weekly_forecast': forecast * 7,
            'monthly_forecast': forecast * 30,
            'based_on_days': len(recent_values)
        },
        'customer_retention': {
            'total_customers': len(customers),
            'returning_customers': returning,
            'retention_rate': retention_rate,
            'new_customers': len(customers) - returning
        },
        'product_associations': associations,
        'predicted_stockouts': predicted_stockouts
    })


# =============================================================================
# DASHBOARD
# =============================================================================

@app.route('/api/dashboard', methods=['GET'])
@login_required
def dashboard():
    today_str = date.today().isoformat()
    month_str = today_str[:7]
    lowstock_threshold = safe_int(get_setting('lowstock', '10'), 10)

    today_sales = list(sales_col.find({'date': today_str, 'status': {'$ne': 'Voided'}}))
    month_sales = list(sales_col.find({
        'date': {'$regex': f'^{safe_regex(month_str)}'},
        'status': {'$ne': 'Voided'}
    }))

    today_total = sum(safe_float(s.get('total', 0), 0) for s in today_sales)
    month_total = sum(safe_float(s.get('total', 0), 0) for s in month_sales)

    low_stock = list(products_col.find({
        'is_active': True,
        '$or': [
            {'$expr': {'$lte': ['$stock', '$min_stock']}},
            {'stock': {'$lte': lowstock_threshold}},
            {'stock': 0}
        ]
    }))
    recent = list(sales_col.find({'status': {'$ne': 'Voided'}}).sort('id', DESCENDING).limit(6))

    weekly = []
    for i in range(6, -1, -1):
        d_str = (date.today() - timedelta(days=i)).isoformat()
        day_sales = list(sales_col.find({'date': d_str, 'status': {'$ne': 'Voided'}}))
        weekly.append({
            'label': datetime.strptime(d_str, '%Y-%m-%d').strftime('%a'),
            'total': sum(safe_float(s.get('total', 0), 0) for s in day_sales)
        })

    wholesale_total = sum(safe_float(s.get('total', 0), 0) for s in sales_col.find({'type': 'Wholesale', 'status': {'$ne': 'Voided'}}))
    retail_total = sum(safe_float(s.get('total', 0), 0) for s in sales_col.find({'type': 'Retail', 'status': {'$ne': 'Voided'}}))

    today_expenses = sum(safe_float(e.get('amount', 0), 0) for e in expenses_col.find({'date': today_str}))
    month_expenses = sum(safe_float(e.get('amount', 0), 0) for e in expenses_col.find({'date': {'$regex': f'^{safe_regex(month_str)}'}}))

    total_loyalty_points = sum(safe_int(c.get('loyalty_points', 0), 0) for c in customers_col.find({}))

    recent_data = []
    prefix = get_setting('invoice_prefix', 'INV')
    for s in recent:
        d = sale_to_dict(s)
        d['invoiceNumber'] = f"{prefix}-{s['id']:05d}"
        recent_data.append(d)

    return jsonify({
        'todayTotal': today_total,
        'todayCount': len(today_sales),
        'monthTotal': month_total,
        'productCount': products_col.count_documents({'is_active': True}),
        'lowStockCount': len(low_stock),
        'customerCount': customers_col.count_documents({}),
        'todayExpenses': today_expenses,
        'monthExpenses': month_expenses,
        'recentSales': recent_data,
        'lowStockItems': [{'id': p['id'], 'name': p['name'], 'stock': p.get('stock', 0)} for p in low_stock],
        'weekly': weekly,
        'wholesaleTotal': wholesale_total,
        'retailTotal': retail_total,
        'totalLoyaltyPoints': total_loyalty_points,
    })


# =============================================================================
# ANALYTICS
# =============================================================================

@app.route('/api/analytics', methods=['GET'])
@login_required
def get_analytics():
    date_from = request.args.get('date_from', '')
    date_to = request.args.get('date_to', '')

    sale_query = {'status': {'$ne': 'Voided'}}
    if date_from or date_to:
        dq = {}
        if date_from: dq['$gte'] = date_from
        if date_to: dq['$lte'] = date_to
        sale_query['date'] = dq
    sales = list(sales_col.find(sale_query))

    total_revenue = sum(safe_float(s.get('total', 0), 0) for s in sales)
    total_cost = sum(safe_float(s.get('cost', 0), 0) for s in sales)
    gross_profit = total_revenue - total_cost

    exp_query = {}
    if date_from or date_to:
        dq = {}
        if date_from: dq['$gte'] = date_from
        if date_to: dq['$lte'] = date_to
        exp_query['date'] = dq
    expenses = list(expenses_col.find(exp_query))
    total_expenses = sum(safe_float(e.get('amount', 0), 0) for e in expenses)

    monthly_data = {}
    for s in sales:
        d = s.get('date')
        if d and len(d) >= 7:
            m = d[:7]
            if m not in monthly_data:
                monthly_data[m] = {'revenue': 0, 'cost': 0, 'expenses': 0}
            monthly_data[m]['revenue'] += safe_float(s.get('total', 0), 0)
            monthly_data[m]['cost'] += safe_float(s.get('cost', 0), 0)
    for e in expenses:
        d = e.get('date')
        if d and len(d) >= 7:
            m = d[:7]
            if m in monthly_data:
                monthly_data[m]['expenses'] += safe_float(e.get('amount', 0), 0)
            else:
                monthly_data[m] = {'revenue': 0, 'cost': 0, 'expenses': safe_float(e.get('amount', 0), 0)}

    monthly = [{'label': m, 'revenue': d['revenue'], 'cost': d['cost'], 'expenses': d['expenses']}
               for m, d in sorted(monthly_data.items())[-12:]]

    category_data = {}
    for s in sales:
        for item in s.get('items', []):
            cat = 'Other'
            prod = products_col.find_one({'id': item.get('productId')})
            if prod and prod.get('category'):
                cat = prod['category']
            category_data[cat] = category_data.get(cat, 0) + (safe_float(item.get('price', 0), 0) * safe_int(item.get('qty', 0), 0))

    categories = [{'name': c, 'value': v} for c, v in sorted(category_data.items(), key=lambda x: x[1], reverse=True)]

    payment_data = {}
    for s in sales:
        m = s.get('payment_method') or 'Cash'
        payment_data[m] = payment_data.get(m, 0) + safe_float(s.get('total', 0), 0)
    payment_methods = [{'name': m, 'value': v} for m, v in payment_data.items()]

    exp_cat_data = {}
    for e in expenses:
        cat = e.get('category') or 'Other'
        exp_cat_data[cat] = exp_cat_data.get(cat, 0) + safe_float(e.get('amount', 0), 0)
    expense_categories = [{'name': c, 'value': v} for c, v in sorted(exp_cat_data.items(), key=lambda x: x[1], reverse=True)]

    product_sales = {}
    for s in sales:
        for item in s.get('items', []):
            pid = item.get('productId')
            if pid:
                if pid not in product_sales:
                    product_sales[pid] = {'rev': 0, 'qty': 0}
                product_sales[pid]['rev'] += safe_float(item.get('price', 0), 0) * safe_int(item.get('qty', 0), 0)
                product_sales[pid]['qty'] += safe_int(item.get('qty', 0), 0)

    top_products = []
    for pid, data in sorted(product_sales.items(), key=lambda x: x[1]['rev'], reverse=True)[:10]:
        prod = products_col.find_one({'id': pid})
        if prod:
            top_products.append({'name': prod['name'], 'rev': data['rev'], 'qty': data['qty']})

    return jsonify({
        'totalRevenue': total_revenue,
        'totalCost': total_cost,
        'grossProfit': gross_profit,
        'totalExpenses': total_expenses,
        'netProfit': gross_profit - total_expenses,
        'margin': (gross_profit / total_revenue * 100) if total_revenue else 0,
        'monthly': monthly,
        'categories': categories,
        'paymentMethods': payment_methods,
        'expenseCategories': expense_categories,
        'topProducts': top_products
    })


# =============================================================================
# EXPORT / IMPORT
# =============================================================================

@app.route('/api/export/<dtype>', methods=['GET'])
@login_required
def export_data(dtype):
    if dtype == 'inventory':
        data = [product_to_dict(p) for p in products_col.find({'is_active': True})]
    elif dtype == 'sales':
        prefix = get_setting('invoice_prefix', 'INV')
        data = []
        for s in sales_col.find({}):
            d = sale_to_dict(s)
            d['invoiceNumber'] = f"{prefix}-{s['id']:05d}"
            data.append(d)
    elif dtype == 'customers':
        data = [customer_to_dict(c) for c in customers_col.find({})]
    elif dtype == 'suppliers':
        data = [{
            'id': s['id'], 'name': s.get('name'), 'contact': s.get('contact'),
            'phone': s.get('phone'), 'email': s.get('email'),
            'address': s.get('address'), 'products': s.get('products'),
            'status': s.get('status'), 'totalSupplied': s.get('total_supplied', 0)
        } for s in suppliers_col.find({})]
    elif dtype == 'expenses':
        data = [{
            'id': e['id'], 'date': e.get('date'), 'category': e.get('category'),
            'description': e.get('description'), 'amount': safe_float(e.get('amount', 0), 0),
            'paymentMethod': e.get('payment_method')
        } for e in expenses_col.find({})]
    elif dtype == 'purchases':
        data = [{
            'id': p['id'], 'date': p.get('date'), 'supplierName': p.get('supplier_name'),
            'productName': p.get('product_name'), 'qty': p.get('qty'),
            'unitCost': p.get('unit_cost'), 'total': p.get('total'),
            'status': p.get('status')
        } for p in purchases_col.find({})]
    elif dtype == 'full':
        data = {
            'inventory': [product_to_dict(p) for p in products_col.find({'is_active': True})],
            'sales': [sale_to_dict(s) for s in sales_col.find({})],
            'customers': [customer_to_dict(c) for c in customers_col.find({})],
            'suppliers': [{'id': s['id'], 'name': s.get('name'), 'contact': s.get('contact')} for s in suppliers_col.find({})],
            'expenses': [{'id': e['id'], 'date': e.get('date'), 'category': e.get('category'),
                          'description': e.get('description'), 'amount': safe_float(e.get('amount', 0), 0)} for e in expenses_col.find({})],
            'settings': {s['_id']: s.get('value') for s in settings_col.find({})},
            'exported_at': datetime.utcnow().isoformat(),
        }
    else:
        return jsonify({'error': 'Unknown export type'}), 400
    return jsonify(data)


@app.route('/api/import/full', methods=['POST'])
@login_required
def import_full():
    d = request.json or {}
    imported = {}

    if 'inventory' in d:
        count = 0
        for row in d['inventory']:
            try:
                if not row.get('name'):
                    continue
                existing = None
                if row.get('sku'):
                    existing = products_col.find_one({'sku': row['sku']})
                if not existing and row.get('barcode'):
                    existing = products_col.find_one({'barcode': row['barcode']})
                doc = {
                    'name': row['name'],
                    'sku': row.get('sku', ''),
                    'barcode': row.get('barcode'),
                    'category': row.get('category', 'Other'),
                    'type': row.get('type', 'Both'),
                    'buy_price': safe_float(row.get('buyPrice', 0), 0),
                    'sell_price': safe_float(row.get('sellPrice', 0), 0),
                    'wsell_price': safe_float(row.get('wsellPrice', 0), 0),
                    'stock': safe_int(row.get('stock', 0), 0),
                    'unit': row.get('unit', 'pcs'),
                    'is_active': True,
                }
                if existing:
                    products_col.update_one({'id': existing['id']}, {'$set': doc})
                else:
                    doc['id'] = next_id('products')
                    doc['min_stock'] = 5
                    products_col.insert_one(doc)
                count += 1
            except Exception as e:
                print(f"[IMPORT] Skipped inventory row: {e}")
        imported['inventory'] = count

    if 'customers' in d:
        count = 0
        for row in d['customers']:
            try:
                if not row.get('name'):
                    continue
                existing = customers_col.find_one({'phone': row.get('phone', '')}) if row.get('phone') else None
                if existing:
                    customers_col.update_one({'id': existing['id']}, {'$set': {
                        'name': row['name'], 'email': row.get('email', ''),
                        'type': row.get('type', 'Retail'), 'address': row.get('address', '')
                    }})
                else:
                    customers_col.insert_one({
                        'id': next_id('customers'),
                        'name': row['name'], 'phone': row.get('phone', ''),
                        'email': row.get('email', ''), 'type': row.get('type', 'Retail'),
                        'address': row.get('address', ''), 'created_date': date.today().isoformat(),
                        'total_purchases': 0, 'credit_limit': 0, 'credit_used': 0,
                        'loyalty_points': 0, 'loyalty_tier': 'Bronze'
                    })
                count += 1
            except Exception as e:
                print(f"[IMPORT] Skipped customer row: {e}")
        imported['customers'] = count

    if 'suppliers' in d:
        count = 0
        for row in d['suppliers']:
            try:
                if not row.get('name'):
                    continue
                existing = suppliers_col.find_one({'name': row['name']})
                doc = {
                    'name': row['name'], 'contact': row.get('contact', ''),
                    'phone': row.get('phone', ''), 'email': row.get('email', ''),
                    'products': row.get('products', ''), 'status': row.get('status', 'Active')
                }
                if existing:
                    suppliers_col.update_one({'id': existing['id']}, {'$set': doc})
                else:
                    doc['id'] = next_id('suppliers')
                    suppliers_col.insert_one(doc)
                count += 1
            except Exception as e:
                print(f"[IMPORT] Skipped supplier row: {e}")
        imported['suppliers'] = count

    log_action('Full Import', f"Full backup imported: {json.dumps(imported)}")
    return jsonify({'ok': True, 'imported': imported})


@app.route('/api/inventory/bulk', methods=['POST'])
@login_required
def bulk_import_inventory():
    data = request.json or []
    count = 0
    for row in data:
        try:
            if not row.get('name'):
                continue
            existing = None
            if row.get('sku'):
                existing = products_col.find_one({'sku': row['sku']})
            if not existing and row.get('barcode'):
                existing = products_col.find_one({'barcode': row['barcode']})
            doc = {
                'name': row['name'], 'sku': row.get('sku', ''),
                'barcode': row.get('barcode'), 'category': row.get('category', 'Other'),
                'type': row.get('type', 'Both'),
                'buy_price': safe_float(row.get('buyPrice', 0), 0),
                'sell_price': safe_float(row.get('sellPrice', 0), 0),
                'wsell_price': safe_float(row.get('wsellPrice', 0), 0),
                'stock': safe_int(row.get('stock', 0), 0),
                'unit': row.get('unit', 'pcs'), 'is_active': True
            }
            if existing:
                products_col.update_one({'id': existing['id']}, {'$set': doc})
            else:
                doc['id'] = next_id('products')
                doc['min_stock'] = 5
                products_col.insert_one(doc)
            count += 1
        except Exception as e:
            print(f"[BULK IMPORT] Skipped product row: {e}")
    log_action('Bulk Import', f"Imported {count} products")
    return jsonify({'ok': True, 'imported': count})


@app.route('/api/customers/bulk', methods=['POST'])
@login_required
def bulk_import_customers():
    data = request.json or []
    count = 0
    for row in data:
        try:
            if not row.get('name'):
                continue
            existing = customers_col.find_one({'phone': row.get('phone', '')}) if row.get('phone') else None
            if existing:
                customers_col.update_one({'id': existing['id']}, {'$set': {
                    'name': row['name'], 'email': row.get('email', ''),
                    'type': row.get('type', 'Retail'), 'address': row.get('address', '')
                }})
            else:
                customers_col.insert_one({
                    'id': next_id('customers'),
                    'name': row['name'], 'phone': row.get('phone', ''),
                    'email': row.get('email', ''), 'type': row.get('type', 'Retail'),
                    'address': row.get('address', ''), 'created_date': date.today().isoformat(),
                    'total_purchases': 0, 'credit_limit': 0, 'credit_used': 0,
                    'loyalty_points': 0, 'loyalty_tier': 'Bronze'
                })
            count += 1
        except Exception as e:
            print(f"[BULK IMPORT] Skipped customer row: {e}")
    log_action('Bulk Import', f"Imported {count} customers")
    return jsonify({'ok': True, 'imported': count})


@app.route('/api/suppliers/bulk', methods=['POST'])
@login_required
def bulk_import_suppliers():
    data = request.json or []
    count = 0
    for row in data:
        try:
            if not row.get('name'):
                continue
            existing = suppliers_col.find_one({'name': row['name']})
            doc = {
                'name': row['name'], 'contact': row.get('contact', ''),
                'phone': row.get('phone', ''), 'email': row.get('email', ''),
                'products': row.get('products', ''), 'status': row.get('status', 'Active')
            }
            if existing:
                suppliers_col.update_one({'id': existing['id']}, {'$set': doc})
            else:
                doc['id'] = next_id('suppliers')
                suppliers_col.insert_one(doc)
            count += 1
        except Exception as e:
            print(f"[BULK IMPORT] Skipped supplier row: {e}")
    log_action('Bulk Import', f"Imported {count} suppliers")
    return jsonify({'ok': True, 'imported': count})


# =============================================================================
# EXPENSES
# =============================================================================

@app.route('/api/expenses', methods=['GET'])
@login_required
def get_expenses():
    date_from = request.args.get('date_from', '')
    date_to = request.args.get('date_to', '')
    category = request.args.get('category', '')
    query = {}
    if date_from or date_to:
        dq = {}
        if date_from: dq['$gte'] = date_from
        if date_to: dq['$lte'] = date_to
        query['date'] = dq
    if category:
        query['category'] = category
    expenses = list(expenses_col.find(query).sort('id', DESCENDING))
    return jsonify([{
        'id': e['id'], 'date': e.get('date'), 'category': e.get('category', ''),
        'description': e.get('description', ''), 'amount': safe_float(e.get('amount', 0), 0),
        'paymentMethod': e.get('payment_method', 'Cash'), 'notes': e.get('notes', '')
    } for e in expenses])


@app.route('/api/expenses', methods=['POST'])
@login_required
def add_expense():
    d = request.json or {}
    if not d.get('description') or d.get('amount') is None:
        return jsonify({'error': 'Description and amount required'}), 400
    eid = next_id('expenses')
    expenses_col.insert_one({
        'id': eid,
        'date': d.get('date', date.today().isoformat()),
        'category': d.get('category', 'General'),
        'description': d['description'],
        'amount': safe_float(d['amount'], 0),
        'payment_method': d.get('paymentMethod', 'Cash'),
        'notes': d.get('notes', ''),
        'receipt_url': None, 'budget_category': None, 'approved_by': None
    })
    log_action('Expense Added', f"Added expense: {d['description']} - {d['amount']}")
    return jsonify({'ok': True}), 201


@app.route('/api/expenses/<int:eid>', methods=['PUT'])
@login_required
def update_expense(eid):
    e = expenses_col.find_one({'id': eid}) or abort_404()
    d = request.json or {}
    expenses_col.update_one({'id': eid}, {'$set': {
        'date': d.get('date', e.get('date')),
        'category': d.get('category', e.get('category')),
        'description': d.get('description', e.get('description')),
        'amount': safe_float(d.get('amount', e.get('amount', 0)), 0),
        'payment_method': d.get('paymentMethod', e.get('payment_method')),
        'notes': d.get('notes', e.get('notes'))
    }})
    log_action('Expense Updated', f"Updated expense: {e.get('description')}")
    return jsonify({'ok': True})


@app.route('/api/expenses/<int:eid>', methods=['DELETE'])
@login_required
def delete_expense(eid):
    e = expenses_col.find_one({'id': eid}) or abort_404()
    expenses_col.delete_one({'id': eid})
    log_action('Expense Deleted', f"Deleted expense: {e.get('description')}")
    return jsonify({'ok': True})


@app.route('/api/expenses/categories', methods=['GET'])
@login_required
def get_expense_categories():
    cats = expenses_col.distinct('category')
    default_cats = ['Rent', 'Utilities', 'Salaries', 'Transport', 'Maintenance',
                    'Marketing', 'Supplies', 'Insurance', 'Taxes', 'General']
    existing = [c for c in cats if c]
    return jsonify(sorted(set(default_cats + existing)))


# =============================================================================
# SUPPLIERS
# =============================================================================

@app.route('/api/suppliers', methods=['GET'])
@login_required
def get_suppliers():
    q = (request.args.get('q', '') or '').lower()
    query = {}
    if q:
        query['name'] = {'$regex': safe_regex(q), '$options': 'i'}
    suppliers = list(suppliers_col.find(query))
    return jsonify([{
        'id': s['id'], 'name': s.get('name', ''), 'contact': s.get('contact', ''),
        'phone': s.get('phone', ''), 'email': s.get('email', ''),
        'address': s.get('address', ''), 'products': s.get('products', ''),
        'status': s.get('status', 'Active'), 'notes': s.get('notes', ''),
        'totalSupplied': s.get('total_supplied', 0),
        'payment_terms': s.get('payment_terms', 'Net 30')
    } for s in suppliers])


@app.route('/api/suppliers', methods=['POST'])
@login_required
def add_supplier():
    d = request.json or {}
    if not d.get('name'):
        return jsonify({'error': 'Supplier name required'}), 400
    sid = next_id('suppliers')
    suppliers_col.insert_one({
        'id': sid, 'name': d['name'], 'contact': d.get('contact', ''),
        'phone': d.get('phone', ''), 'email': d.get('email', ''),
        'address': d.get('address', ''), 'products': d.get('products', ''),
        'status': d.get('status', 'Active'), 'notes': d.get('notes', ''),
        'total_supplied': 0, 'rating': 0, 'delivery_time': 0,
        'payment_terms': d.get('payment_terms', 'Net 30'), 'tax_id': None
    })
    log_action('Supplier Added', f"Added supplier: {d['name']}")
    return jsonify({'ok': True}), 201


@app.route('/api/suppliers/<int:sid>', methods=['PUT'])
@login_required
def update_supplier(sid):
    s = suppliers_col.find_one({'id': sid}) or abort_404()
    d = request.json or {}
    suppliers_col.update_one({'id': sid}, {'$set': {
        'name': d.get('name', s.get('name')),
        'contact': d.get('contact', s.get('contact')),
        'phone': d.get('phone', s.get('phone')),
        'email': d.get('email', s.get('email')),
        'address': d.get('address', s.get('address')),
        'products': d.get('products', s.get('products')),
        'status': d.get('status', s.get('status')),
        'notes': d.get('notes', s.get('notes')),
        'payment_terms': d.get('payment_terms', s.get('payment_terms'))
    }})
    log_action('Supplier Updated', f"Updated supplier: {s.get('name')}")
    return jsonify({'ok': True})


@app.route('/api/suppliers/<int:sid>', methods=['DELETE'])
@login_required
def delete_supplier(sid):
    s = suppliers_col.find_one({'id': sid}) or abort_404()
    suppliers_col.delete_one({'id': sid})
    log_action('Supplier Deleted', f"Deleted supplier: {s.get('name')}")
    return jsonify({'ok': True})


# =============================================================================
# PURCHASES
# =============================================================================

@app.route('/api/purchases', methods=['GET'])
@login_required
def get_purchases():
    date_from = request.args.get('date_from', '')
    date_to = request.args.get('date_to', '')
    query = {}
    if date_from or date_to:
        dq = {}
        if date_from: dq['$gte'] = date_from
        if date_to: dq['$lte'] = date_to
        query['date'] = dq
    purchases = list(purchases_col.find(query).sort('id', DESCENDING))
    return jsonify([{
        'id': p['id'], 'date': p.get('date'), 'supplierId': p.get('supplier_id'),
        'supplierName': p.get('supplier_name', ''), 'productId': p.get('product_id'),
        'productName': p.get('product_name', ''), 'qty': p.get('qty', 0),
        'unitCost': p.get('unit_cost', 0), 'total': p.get('total', 0),
        'status': p.get('status', 'Received'), 'notes': p.get('notes', '')
    } for p in purchases])


@app.route('/api/purchases', methods=['POST'])
@login_required
def add_purchase():
    d = request.json or {}
    supp = suppliers_col.find_one({'id': d.get('supplierId')})
    prod = products_col.find_one({'id': d.get('productId')})
    qty = safe_int(d.get('qty', 0), 0)
    cost = safe_float(d.get('unitCost', 0), 0)
    status = d.get('status', 'Received')
    total = qty * cost

    purchases_col.insert_one({
        'id': next_id('purchases'),
        'date': d.get('date', date.today().isoformat()),
        'supplier_id': d.get('supplierId'),
        'supplier_name': supp['name'] if supp else '',
        'product_id': d.get('productId'),
        'product_name': prod['name'] if prod else '',
        'qty': qty, 'unit_cost': cost, 'total': total, 'status': status,
        'notes': d.get('notes', ''), 'po_number': None,
        'batch_number': d.get('batchNumber'), 'expiry_date': None,
        'received_by': session.get('user_name')
    })

    if status == 'Received' and prod:
        products_col.update_one({'id': prod['id']}, {'$set': {
            'buy_price': cost,
            'last_restock_date': date.today().isoformat()
        }, '$inc': {'stock': qty}})

    if supp:
        suppliers_col.update_one({'id': supp['id']}, {'$inc': {'total_supplied': total}})

    log_action('Purchase Added', f"Added purchase: {prod['name'] if prod else 'Unknown'} x{qty}")
    return jsonify({'ok': True}), 201


@app.route('/api/purchases/<int:pid>', methods=['DELETE'])
@login_required
def delete_purchase(pid):
    p = purchases_col.find_one({'id': pid}) or abort_404()
    purchases_col.delete_one({'id': pid})
    log_action('Purchase Deleted', f"Deleted purchase #{pid}")
    return jsonify({'ok': True})


# =============================================================================
# PURCHASE ORDERS
# =============================================================================

@app.route('/api/purchase-orders', methods=['GET'])
@login_required
def get_purchase_orders():
    date_from = request.args.get('date_from', '')
    date_to = request.args.get('date_to', '')
    query = {}
    if date_from or date_to:
        dq = {}
        if date_from: dq['$gte'] = date_from
        if date_to: dq['$lte'] = date_to
        query['order_date'] = dq
    orders = list(po_col.find(query).sort('id', DESCENDING))
    return jsonify([{
        'id': po['id'], 'po_number': po.get('po_number'),
        'supplier_id': po.get('supplier_id'), 'supplier_name': po.get('supplier_name', ''),
        'order_date': po.get('order_date'), 'expected_delivery': po.get('expected_delivery'),
        'actual_delivery': po.get('actual_delivery'), 'status': po.get('status'),
        'subtotal': safe_float(po.get('subtotal', 0), 0), 'tax': safe_float(po.get('tax', 0), 0),
        'total': safe_float(po.get('total', 0), 0), 'notes': po.get('notes', ''),
        'items': po.get('items', []), 'created_by': po.get('created_by'),
        'created_at': po.get('created_at')
    } for po in orders])


@app.route('/api/purchase-orders', methods=['POST'])
@login_required
def create_purchase_order():
    d = request.json or {}
    supplier_id = d.get('supplier_id')
    items = d.get('items', [])
    if not supplier_id or not items:
        return jsonify({'error': 'Supplier and items required'}), 400
    subtotal = sum(safe_int(item.get('qty', 0), 0) * safe_float(item.get('cost', 0), 0) for item in items)
    total = subtotal
    po_id = next_id('purchase_orders')
    po_number = generate_po_number()
    po_col.insert_one({
        'id': po_id, 'po_number': po_number,
        'supplier_id': supplier_id, 'supplier_name': d.get('supplier_name', ''),
        'order_date': date.today().isoformat(),
        'expected_delivery': d.get('expected_delivery'),
        'actual_delivery': None, 'status': 'Draft',
        'subtotal': subtotal, 'tax': 0, 'total': total,
        'notes': d.get('notes', ''), 'items': items,
        'created_by': session.get('user_id'),
        'created_at': datetime.utcnow().isoformat()
    })
    # Do NOT create purchase records at draft time — only when received.
    log_action('Purchase Order Created', f"PO #{po_number} created")
    return jsonify({'ok': True, 'po_number': po_number})


# =============================================================================
# USERS
# =============================================================================

ROLE_PERMISSIONS = {
    'Admin': None,
    'Manager': ['dashboard','inventory','categories','sales','customers','suppliers','purchases','expenses','analytics','reports','export','import','users','settings'],
    'Cashier': ['dashboard','sales','customers'],
    'Stock Keeper': ['dashboard','inventory','categories','purchases','suppliers'],
    'Accountant': ['dashboard','analytics','expenses','export','sales','reports'],
}


@app.route('/api/users', methods=['GET'])
@login_required
def get_users():
    users = list(users_col.find({}))
    return jsonify([{
        'id': u['id'], 'name': u.get('name'), 'username': u.get('username'),
        'role': u.get('role'), 'status': u.get('status'),
        'permissions': u.get('permissions'),
        'lastLogin': u.get('last_login'),
        'createdAt': u.get('created_at'),
        'avatar': u.get('avatar')
    } for u in users])


@app.route('/api/users', methods=['POST'])
@login_required
def add_user():
    d = request.json or {}
    name = (d.get('name') or '').strip()
    username = (d.get('username') or '').strip()
    password = d.get('password') or ''
    role = d.get('role', 'Cashier')
    if not name or not username or not password:
        return jsonify({'error': 'All fields required'}), 400
    if users_col.find_one({'username': username}):
        return jsonify({'error': 'Username already exists'}), 409

    custom_perms = d.get('permissions')
    if custom_perms is not None:
        perms = custom_perms
    elif role in ROLE_PERMISSIONS and ROLE_PERMISSIONS[role] is not None:
        perms = ROLE_PERMISSIONS[role]
    else:
        perms = None

    uid = next_id('users')
    users_col.insert_one({
        'id': uid, 'name': name, 'username': username, 'password': hash_password(password),
        'role': role, 'status': d.get('status', 'Active'),
        'permissions': perms, 'last_login': None,
        'created_at': datetime.utcnow().isoformat(),
        'employee_id': None, 'shift': 'Day', 'commission_rate': 0,
        'hire_date': None, 'phone': None, 'address': None,
        'avatar': d.get('avatar') or None
    })
    log_action('User Added', f"Added user: {username} ({role})")
    return jsonify({'ok': True}), 201


@app.route('/api/users/<int:uid>', methods=['PUT'])
@login_required
def update_user(uid):
    u = users_col.find_one({'id': uid}) or abort_404()
    d = request.json or {}
    updates = {}
    requester_role = session.get('user_role')

    if 'name' in d: updates['name'] = d['name']
    if 'role' in d:
        new_role = d['role']
        # Prevent non-admin users from escalating to Admin
        if new_role == 'Admin' and requester_role != 'Admin':
            return jsonify({'error': 'Only Admin can assign the Admin role'}), 403
        updates['role'] = new_role
        if d.get('permissions') is not None:
            updates['permissions'] = d['permissions']
        elif new_role in ROLE_PERMISSIONS and ROLE_PERMISSIONS[new_role] is not None:
            updates['permissions'] = ROLE_PERMISSIONS[new_role]
        else:
            updates['permissions'] = None
    if 'status' in d: updates['status'] = d['status']
    if 'avatar' in d: updates['avatar'] = d['avatar']
    if 'password' in d and d['password']:
        updates['password'] = hash_password(d['password'])
    if 'permissions' in d and d['permissions'] is not None and 'permissions' not in updates:
        updates['permissions'] = d['permissions']
    if updates:
        users_col.update_one({'id': uid}, {'$set': updates})
    log_action('User Updated', f"Updated user: {u.get('username')}")
    return jsonify({'ok': True})


@app.route('/api/users/<int:uid>', methods=['DELETE'])
@login_required
def delete_user(uid):
    if uid == 1:
        return jsonify({'error': 'Cannot delete main admin'}), 403
    u = users_col.find_one({'id': uid}) or abort_404()
    users_col.delete_one({'id': uid})
    log_action('User Deleted', f"Deleted user: {u.get('username')}")
    return jsonify({'ok': True})


@app.route('/api/roles', methods=['GET'])
@login_required
def get_roles():
    return jsonify([{'role': r, 'permissions': p} for r, p in ROLE_PERMISSIONS.items()])


# =============================================================================
# CLEAR DATA
# =============================================================================

@app.route('/api/clear/<dtype>', methods=['DELETE'])
@login_required
@require_admin
def clear_data(dtype):
    mapping = {
        'sales': sales_col, 'inventory': products_col, 'customers': customers_col,
        'suppliers': suppliers_col, 'expenses': expenses_col, 'purchases': purchases_col,
        'audit-logs': audit_col,
    }
    col = mapping.get(dtype)
    if not col:
        return jsonify({'error': 'Unknown type'}), 400
    col.delete_many({})
    log_action('Clear Data', f"Cleared {dtype} data")
    return jsonify({'ok': True})


@app.route('/api/reset', methods=['DELETE'])
@login_required
@require_admin
def reset_all():
    for col in [sales_col, suspended_col, purchases_col, po_col, products_col,
                customers_col, suppliers_col, expenses_col, categories_col,
                settings_col, audit_col, loyalty_tx_col, loyalty_rw_col,
                stock_adj_col, budgets_col, campaigns_col]:
        col.delete_many({})
    users_col.delete_many({'id': {'$ne': 1}})
    # Reset counters except users id 1
    for c in ['categories','products','customers','suppliers','sales',
              'suspended_sales','purchases','purchase_orders','expenses',
              'loyalty_transactions','loyalty_rewards','audit_logs']:
        counters_col.update_one({'_id': c}, {'$set': {'seq': 0}}, upsert=True)
    seed_data()
    log_action('Factory Reset', "System factory reset performed")
    return jsonify({'ok': True})


# =============================================================================
# SEED DATA
# =============================================================================

def seed_data():
    # Admin user — hashed password, no well-known plaintext default
    try:
        if users_col.count_documents({}) == 0:
            admin_password = os.environ.get('ADMIN_PASSWORD', 'ChangeMe123!')
            users_col.insert_one({
                'id': next_id('users'),
                'name': "Deboat Admin",
                'username': "admin",
                'password': hash_password(admin_password),
                'role': "Admin",
                'status': "Active",
                'permissions': None,
                'last_login': None,
                'created_at': datetime.utcnow().isoformat(),
                'employee_id': None, 'shift': 'Day', 'commission_rate': 0,
                'hire_date': None, 'phone': None, 'address': None
            })
            print("[SEED] Admin user created. Set ADMIN_PASSWORD env var and change the default password on first login.")
    except Exception as e:
        print(f"Skipping user seed (already exists): {e}")

    # Categories
    try:
        if categories_col.count_documents({}) == 0:
            cats = [
                ('Beverages', 'Drinks and liquids', '#2d6a4f', 1.0),
                ('Grains', 'Rice, flour, cereals', '#f4a261', 1.2),
                ('Dairy', 'Milk, cheese, eggs', '#52b788', 1.0),
                ('Snacks', 'Biscuits, chips, sweets', '#e76f51', 1.0),
                ('Personal Care', 'Hygiene and beauty', '#264653', 1.0),
                ('Cleaning', 'Detergents and cleaners', '#2a9d8f', 1.0),
                ('Condiments', 'Oils, sauces, spices', '#e9c46a', 1.0),
                ('Frozen', 'Frozen foods', '#4cc9f0', 1.0),
                ('Other', 'Miscellaneous items', '#6b7280', 1.0),
            ]
            for name, desc, color, mult in cats:
                categories_col.insert_one({
                    'id': next_id('categories'), 'name': name,
                    'description': desc, 'color': color,
                    'loyalty_points_multiplier': mult
                })
    except Exception as e:
        print(f"Skipping categories seed: {e}")

    # Loyalty rewards
    try:
        if loyalty_rw_col.count_documents({}) == 0:
            rewards = [
                ('₵5 Discount', 'Redeem 500 points for ₵5 off your next purchase', 500, 5.0),
                ('₵10 Discount', 'Redeem 1000 points for ₵10 off your next purchase', 1000, 10.0),
                ('₵20 Discount', 'Redeem 2000 points for ₵20 off your next purchase', 2000, 20.0),
            ]
            for name, desc, pts, val in rewards:
                loyalty_rw_col.insert_one({
                    'id': next_id('loyalty_rewards'), 'name': name,
                    'description': desc, 'points_required': pts,
                    'reward_type': 'discount', 'discount_value': val,
                    'product_id': None, 'is_active': True, 'expiry_days': 30
                })
    except Exception as e:
        print(f"Skipping loyalty rewards seed: {e}")

    defaults = {
        'name': "Deboat's Favour",
        'address': '123 Market Street, Accra, Ghana',
        'phone': '+233 24 000 0000',
        'email': 'info@deboatfavour.com',
        'currency': '₵',
        'lowstock': '10',
        'footer': "Thank you for shopping at Deboat's Favour!",
        'tax_rate': '0',
        'tax_name': 'Tax',
        'invoice_prefix': 'INV',
        'theme_brand': '#1a3a2a',
        'theme_brand_mid': '#2d6a4f',
        'theme_brand_light': '#52b788',
        'theme_accent': '#f4a261',
        'db_type': 'mongodb',
        'system_name': "Deboat's Favour",
        'system_tagline': 'Management System',
        'smtp_host': 'smtp.gmail.com',
        'smtp_port': '587',
        'smtp_user': '',
        'smtp_password': '',
        'alert_email': '',
        'enable_audit_logs': 'true',
        'enable_email_alerts': 'false',
        'loyalty_enabled': 'true',
        'points_to_currency_rate': '100',
        'birthday_discount': '10',
        'points_expiry': '365',
        'silver_tier': '2000',
        'gold_tier': '5000',
        'platinum_tier': '10000',
    }
    for k, v in defaults.items():
        try:
            settings_col.update_one({'_id': k}, {'$setOnInsert': {'value': v}}, upsert=True)
        except Exception as e:
            print(f"Skipping setting {k}: {e}")


# =============================================================================
# INIT
# =============================================================================

def init_db():
    """Create indexes and seed data. Safe to run every boot (idempotent)."""
    try:
        db.command('ping')
    except Exception as e:
        print(f"[INIT] MongoDB not reachable: {e}")
        return

    # Indexes
    try:
        users_col.create_index('username', unique=True, sparse=True)
        users_col.create_index('id', unique=True)
        categories_col.create_index('name', unique=True, sparse=True)
        categories_col.create_index('id', unique=True)
        products_col.create_index('id', unique=True)
        products_col.create_index('barcode', sparse=True)
        products_col.create_index('sku', sparse=True)
        customers_col.create_index('id', unique=True)
        suppliers_col.create_index('id', unique=True)
        sales_col.create_index('id', unique=True)
        sales_col.create_index('date')
        suspended_col.create_index('id', unique=True)
        purchases_col.create_index('id', unique=True)
        expenses_col.create_index('id', unique=True)
        expenses_col.create_index('date')
        loyalty_tx_col.create_index('id', unique=True)
        loyalty_rw_col.create_index('id', unique=True)
        po_col.create_index('id', unique=True)
        audit_col.create_index('id', unique=True)
        audit_col.create_index('timestamp')
    except Exception as e:
        print(f"Index creation warning: {e}")

    seed_data()


init_db()


# =============================================================================
# MAIN
# =============================================================================

if __name__ == '__main__':
    app.run(
        host=os.environ.get('FLASK_HOST', '127.0.0.1'),
        port=int(os.environ.get('FLASK_PORT', '5000')),
        debug=os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    )
