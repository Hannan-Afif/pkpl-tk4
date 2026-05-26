<details>

<summary>

# Aplikasi Ride-Hailing Platform Aman (PKPL Tugas 3)

</summary>

## 1. Deskripsi Aplikasi

### Skenario Bisnis
Aplikasi ini adalah platform ride-hailing yang memungkinkan pengguna untuk:
- **Penumpang (PASSENGER):** Memesan perjalanan dengan menentukan lokasi jemput dan tujuan, melihat riwayat perjalanan, membatalkan perjalanan, dan memberikan rating terhadap sopir
- **Sopir (DRIVER):** Menerima permintaan perjalanan, memulai dan menyelesaikan perjalanan, serta menerima rating dari penumpang
- **Admin (ADMIN):** Melihat statistik keseluruhan platform (total pengguna, perjalanan, review)

### Stack Teknologi
- **Framework:** Django 6.0.5 (Python web framework)
- **Database:** SQLite3 (relational database)
- **Authentication:** Custom session-based dengan hashing password PBKDF2
- **Template Engine:** Django Template Language dengan auto-escaping
- **Security Features:**
  - CSRF Protection (Cross-Site Request Forgery)
  - Input Sanitization (XSS Prevention)
  - Rate Limiting (Brute-force Protection)
  - ORM Query (SQL Injection Prevention)
  - Role-Based Access Control (RBAC)

### Fitur Utama
1. **Sistem Autentikasi Aman**
   - Registrasi dengan validasi role (PASSENGER/DRIVER)
   - Login dengan rate limiting (max 5 percobaan dalam 15 menit)
   - Password hashing dengan PBKDF2
   - Session management dengan invalidasi saat logout

2. **Workflow Perjalanan**
   - Penumpang membuat permintaan perjalanan
   - Sopir menerima permintaan dari antrian
   - Sopir memulai dan menyelesaikan perjalanan
   - Penumpang memberikan rating dan review

3. **Pencarian dan Filter Aman**
   - Search dengan ORM Django (tidak rentan SQL Injection)
   - Filter berdasarkan lokasi jemput/tujuan
   - Sanitisasi input sebelum disimpan

4. **Admin Panel**
   - Overview statistik real-time
   - Total pengguna, perjalanan, review
   - Breakdown berdasarkan role dan status

---

## 2. Implementasi Secure Coding

### 2.1 SQL Injection Prevention (CWE-89)

**📋 Kerentanan:** SQL Injection memungkinkan attacker menjalankan SQL commands arbitrer melalui input yang tidak divalidasi.

#### ❌ Kode Rentan (CONTOH - TIDAK DIGUNAKAN)
```python
# RENTAN - String concatenation (DO NOT USE)
username = request.POST.get('username')
query = f"SELECT * FROM main_user WHERE username = '{username}'"
# Attacker dapat input: admin' OR '1'='1' --
# Menjadi: SELECT * FROM main_user WHERE username = 'admin' OR '1'='1' --'
# Hasil: Semua record ditampilkan
```

#### ✅ Implementasi Aman (YANG DIGUNAKAN)
```python
# main/views.py - Login view dengan ORM Django
from django.db.models import Q

def login(request):
    if request.method == 'POST':
        username = request.POST.get('username', '')
        password = request.POST.get('password', '')
        
        # Menggunakan Django ORM - queries diparameterisasi otomatis
        try:
            user_obj = User.objects.get(username=username)
            if user_obj.check_password(password):
                # Login berhasil
                request.session['user_id'] = user_obj.id
            else:
                return render(request, 'main/login.html', {'error': 'Invalid credentials'})
        except User.DoesNotExist:
            return render(request, 'main/login.html', {'error': 'Invalid credentials'})
```

**Fitur Aman:**
- ✅ Menggunakan `User.objects.get()` - Django ORM mengotomasi parameterization
- ✅ Tidak ada string concatenation dengan user input
- ✅ Query dijalankan sebagai prepared statement
- ✅ Database engine menangani escaping

**Pencarian Aman dengan Filter:**
```python
# main/views.py - Ride history search
def ride_history(request):
    rides = Ride.objects.filter(passenger=request.user_obj).order_by('-created_at')
    
    search_query = request.GET.get('search', '').strip()
    if search_query:
        # ORM dengan Q objects - aman dari SQL Injection
        rides = rides.filter(
            Q(pickup_location__icontains=search_query) |
            Q(dropoff_location__icontains=search_query)
        )
    
    return render(request, 'main/ride_history.html', {'rides': rides})
```

**Hasil Testing:**
- Input: `' OR '1'='1' --` di field search lokasi
- Output: Treated as literal string, no SQL injection
- Status: ✅ PASS (TC-SQLi-04g)

---

### 2.2 XSS Prevention (Code Injection) (CWE-79)

**📋 Kerentanan:** Cross-Site Scripting (XSS) memungkinkan attacker inject JavaScript code yang dijalankan di browser pengguna lain.

#### ❌ Kode Rentan (CONTOH - TIDAK DIGUNAKAN)
```python
# RENTAN - Langsung render user input tanpa escape
def vulnerable_rate_ride(request, ride_id):
    review_text = request.POST.get('review', '')
    ride = Ride.objects.get(id=ride_id)
    
    # Langsung menyimpan tanpa sanitisasi
    RideReview.objects.create(
        ride=ride,
        review_text=review_text  # Bisa berisi <svg onload=alert('XSS')>
    )
    
    # Template tanpa escaping
    # {{ review.review_text }}  <- Jika tidak di-escape, XSS bisa terjadi
```

#### ✅ Implementasi Aman (YANG DIGUNAKAN)

**Backend - Input Sanitization:**
```python
# main/forms.py
from django import forms
from django.utils.html import strip_tags
from django.utils.text import slugify

class RideReviewForm(forms.Form):
    rating = forms.IntegerField(min_value=1, max_value=5)
    review_text = forms.CharField(
        widget=forms.Textarea,
        required=False,
        max_length=500
    )
    
    def clean_review_text(self):
        review_text = self.cleaned_data.get('review_text', '')
        # Menghapus semua HTML tags dari review
        sanitized = strip_tags(review_text)
        return sanitized

# main/views.py - Rate ride dengan sanitisasi
from django.utils.html import escape

def rate_ride(request, ride_id):
    if request.method == 'POST':
        form = RideReviewForm(request.POST)
        if form.is_valid():
            review_text = form.cleaned_data['review_text']
            
            # Double sanitization untuk extra safety
            review_text = escape(review_text)
            
            RideReview.objects.create(
                ride=ride,
                rating=form.cleaned_data['rating'],
                review_text=review_text
            )
```

**Frontend - Template Auto-Escaping:**
```html
<!-- main/templates/main/ride_history.html -->
<!-- Django template auto-escaping ON (default) -->
<div class="review">
    <!-- {{ }} syntax otomatis escape HTML special chars -->
    <p>Review: {{ review.review_text }}</p>
    <!-- & menjadi &amp;, < menjadi &lt;, > menjadi &gt;, dll -->
</div>
```

**Fitur Aman:**
- ✅ `strip_tags()` menghapus semua HTML/JavaScript tags
- ✅ `escape()` mengkonversi karakter khusus ke entity HTML
- ✅ Django template `{{ }}` syntax otomatis escape
- ✅ Double sanitization: backend + template level

**Hasil Testing:**
- Input: `<svg/onload=alert('xss')>` di field review
- Stored: Empty string (tags dihapus oleh strip_tags)
- Rendered: Tidak ada alert() muncul
- Status: ✅ PASS (TC-CI-04g)

---

### 2.3 Broken Authentication Prevention (CWE-256/CWE-916)

**📋 Kerentanan:** Autentikasi yang lemah memungkinkan attacker:
- Menebak password (brute-force)
- Menggunakan password plaintext
- Mengakses akun tanpa verifikasi yang kuat

#### ❌ Kode Rentan (CONTOH - TIDAK DIGUNAKAN)
```python
# RENTAN - Password plaintext dan no rate limiting
def vulnerable_login(request):
    username = request.POST.get('username')
    password = request.POST.get('password')
    
    # Password tidak di-hash, disimpan dan dibandingkan plaintext
    user = User.objects.get(username=username)
    if user.password == password:  # BERBAHAYA!
        login(user)
    
    # Tidak ada rate limiting, brute-force bisa dilakukan
    # Attacker bisa coba jutaan kombinasi password
```

#### ✅ Implementasi Aman (YANG DIGUNAKAN)

**Password Hashing dengan PBKDF2:**
```python
# main/models.py - User model dengan secure password handling
from django.contrib.auth.hashers import make_password, check_password

class User(models.Model):
    ROLE_CHOICES = [('PASSENGER', 'Passenger'), ('DRIVER', 'Driver'), ('ADMIN', 'Admin')]
    
    username = models.CharField(max_length=100, unique=True)
    email = models.EmailField(unique=True)
    password = models.CharField(max_length=255)  # Menyimpan hash, bukan plaintext
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default='PASSENGER')
    
    def set_password(self, raw_password):
        # Menggunakan Django's PBKDF2 hashing algorithm
        # Default: 600,000 iterations (OWASP recommended)
        self.password = make_password(raw_password)
    
    def check_password(self, raw_password):
        # Constant-time comparison - mencegah timing attacks
        return check_password(raw_password, self.password)

# Saat registrasi
def register(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        
        # Hash password sebelum disimpan
        user = User(username=username, email=email)
        user.set_password(password)  # PBKDF2 hashing
        user.save()
```

**Rate Limiting - Prevent Brute-Force:**
```python
# main/models.py - Track login attempts
class LoginAttempt(models.Model):
    username = models.CharField(max_length=100)
    timestamp = models.DateTimeField(auto_now_add=True)

# main/views.py - Login dengan rate limiting
from django.utils import timezone
from datetime import timedelta

def login(request):
    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')
        
        # Check recent failed login attempts
        cutoff_time = timezone.now() - timedelta(minutes=15)
        recent_attempts = LoginAttempt.objects.filter(
            username=username,
            timestamp__gte=cutoff_time
        ).count()
        
        if recent_attempts >= 5:
            # Account temporarily locked
            return render(request, 'main/login.html', {
                'error': 'Account temporarily locked. Try again after 15 minutes.'
            }, status=200)
        
        try:
            user_obj = User.objects.get(username=username)
            if user_obj.check_password(password):
                # Login berhasil - hapus login attempts
                LoginAttempt.objects.filter(username=username).delete()
                request.session['user_id'] = user_obj.id
                return redirect('main:dashboard')
            else:
                # Password salah - record attempt
                LoginAttempt.objects.create(username=username)
                return render(request, 'main/login.html', {
                    'error': 'Invalid username or password'
                }, status=200)
        except User.DoesNotExist:
            # Username tidak ada - record attempt
            LoginAttempt.objects.create(username=username)
            return render(request, 'main/login.html', {
                'error': 'Invalid username or password'
            }, status=200)
```

**Fitur Aman:**
- ✅ Password di-hash menggunakan PBKDF2 (600,000 iterations)
- ✅ Tidak pernah menyimpan atau membandingkan plaintext password
- ✅ Rate limiting: max 5 percobaan per 15 menit
- ✅ Constant-time comparison untuk mencegah timing attacks
- ✅ Session invalidation saat logout

**Hasil Testing:**
- Skenario: 6 login attempts dengan password salah
- Attempt 1-5: "Invalid username or password"
- Attempt 6: "Account temporarily locked. Try again after 15 minutes."
- Status: ✅ PASS (TC-BA-04g)

---

### 2.4 CSRF Protection (CWE-352)

**📋 Kerentanan:** Cross-Site Request Forgery memungkinkan attacker memaksa user mengerjakan aksi tanpa persetujuan (e.g., membatalkan perjalanan, transfer dana).

#### ❌ Kode Rentan (CONTOH - TIDAK DIGUNAKAN)
```html
<!-- RENTAN - Tidak ada CSRF token -->
<form method="POST" action="/rides/5/cancel/">
    <button type="submit">Cancel Ride</button>
</form>

<!-- Attacker bisa membuat form di malicious website -->
<!-- Saat user mengunjungi, form auto-submit tanpa consent -->
<form id="csrf_attack" method="POST" action="http://ride-platform.com/rides/5/cancel/">
    <input type="hidden" name="action" value="cancel">
</form>
<script>document.getElementById('csrf_attack').submit();</script>
```

#### ✅ Implementasi Aman (YANG DIGUNAKAN)

**Django CSRF Middleware & Tokens:**
```python
# ga_ada_ide/settings.py - CSRF Protection Configuration
MIDDLEWARE = [
    # ... other middleware ...
    'django.middleware.csrf.CsrfViewMiddleware',  # ENABLED
]

CSRF_COOKIE_SECURE = True  # HTTPS only (in production)
CSRF_COOKIE_HTTPONLY = True  # No JavaScript access
CSRF_COOKIE_SAMESITE = 'Strict'  # Prevent cross-origin submission
CSRF_TRUSTED_ORIGINS = ['localhost:8000']  # Whitelist trusted domains
```

**Backend - CSRF Token Verification:**
```python
# main/views.py - Cancel ride dengan CSRF protection
from django.views.decorators.http import require_http_methods
from django.middleware.csrf import csrf_exempt

@login_required_custom
@role_required('PASSENGER')
@require_http_methods(["POST"])  # Hanya terima POST
def cancel_ride(request, ride_id):
    # CSRF token divalidasi otomatis oleh Django middleware
    # Jika token tidak valid atau missing: HTTP 403 Forbidden
    
    try:
        ride = Ride.objects.get(id=ride_id, passenger=request.user_obj)
        if ride.status == 'PENDING':
            ride.status = 'CANCELLED'
            ride.save()
            return redirect('main:ride_history')
    except Ride.DoesNotExist:
        return HttpResponseForbidden("Ride not found")
```

**Frontend - CSRF Token di Template:**
```html
<!-- main/templates/main/ride_history.html -->
<form method="POST" action="{% url 'main:cancel_ride' ride.id %}">
    <!-- Token CSRF wajib di setiap form POST -->
    {% csrf_token %}
    
    <button type="submit" class="btn btn-danger">Cancel Ride</button>
</form>

<!-- Rendered HTML akan terlihat seperti: -->
<!-- <input type="hidden" name="csrfmiddlewaretoken" value="x5YiGdfkLoEDWSd3v3cv..."> -->
```

**Fitur Aman:**
- ✅ CSRF middleware enabled di Django settings
- ✅ `{% csrf_token %}` di semua form POST/PUT/DELETE
- ✅ Token di-validate otomatis setiap request
- ✅ Token unique per user session (tidak dapat digunakan ulang)
- ✅ SameSite cookie policy mencegah cross-origin attacks

**Hasil Testing:**
- Request: POST /rides/5/cancel/ tanpa CSRF token
- Response: HTTP 403 Forbidden
- Message: "CSRF token missing or incorrect"
- Status: ✅ PASS (TC-CSRF-04g)

---

## 3. Role-Based Access Control (RBAC)

### Implementasi

```python
# main/views.py - Custom role-based decorator definition
from functools import wraps
from django.http import HttpResponseForbidden

def role_required(*allowed_roles):
    """
    Decorator untuk memastikan user memiliki role yang tepat sebelum mengakses view.
    Implemented dalam main/views.py bersama dengan view functions.
    """
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            user_id = request.session.get('user_id')
            if not user_id:
                return redirect('main:login')
            
            user_obj = User.objects.get(id=user_id)
            
            # Validasi role - hanya allowed_roles yang bisa akses
            if user_obj.role not in allowed_roles:
                return HttpResponseForbidden(
                    "Anda tidak memiliki izin untuk mengakses resource ini"
                )
            
            # Attach user ke request untuk digunakan di view
            request.user_obj = user_obj
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator
```

### Penggunaan pada Views

```python
# main/views.py - Contoh penggunaan role_required decorator

# Hanya DRIVER yang bisa akses driver queue
@login_required_custom
@role_required('DRIVER')
def driver_queue(request):
    """View khusus driver untuk melihat antrian perjalanan pending"""
    pending_rides = Ride.objects.filter(status='PENDING')
    return render(request, 'main/ride_list.html', {'rides': pending_rides})

# Hanya ADMIN yang bisa akses admin panel
@login_required_custom
@role_required('ADMIN')
def admin_panel(request):
    """View khusus admin untuk melihat statistik platform"""
    stats = {
        'total_users': User.objects.count(),
        'total_rides': Ride.objects.count(),
        'completed_rides': Ride.objects.filter(status='COMPLETED').count(),
        'drivers_count': User.objects.filter(role='DRIVER').count(),
        'passengers_count': User.objects.filter(role='PASSENGER').count(),
        'total_reviews': RideReview.objects.count(),
    }
    return render(request, 'main/admin_panel.html', stats)

# Hanya PASSENGER yang bisa membuat perjalanan baru
@login_required_custom
@role_required('PASSENGER')
def ride_create(request):
    """View untuk passenger membuat perjalanan baru"""
    if request.method == 'POST':
        form = RideRequestForm(request.POST)
        if form.is_valid():
            ride = Ride.objects.create(
                passenger=request.user_obj,
                pickup_location=form.cleaned_data['pickup_location'],
                dropoff_location=form.cleaned_data['dropoff_location'],
                status='PENDING'
            )
            return redirect('main:ride_history')
    else:
        form = RideRequestForm()
    return render(request, 'main/ride_create.html', {'form': form})
```

### Pembatasan Registrasi

```python
# main/views.py - Registration dengan validasi role

def register(request):
    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        email = request.POST.get('email', '').strip()
        password = request.POST.get('password', '')
        role = request.POST.get('role', 'PASSENGER')
        
        # VALIDASI: ADMIN role tidak boleh di-register melalui public form
        # ADMIN harus dibuat manual via Django shell untuk keamanan
        if role == 'ADMIN':
            return render(request, 'main/register.html', {
                'error': 'Registrasi admin tidak diizinkan. Admin harus dibuat oleh administrator.'
            })
        
        # Hanya PASSENGER dan DRIVER yang bisa di-register
        if role not in ['PASSENGER', 'DRIVER']:
            return render(request, 'main/register.html', {
                'error': 'Role tidak valid. Pilih PASSENGER atau DRIVER.'
            })
        
        # Validasi username belum terdaftar
        if User.objects.filter(username=username).exists():
            return render(request, 'main/register.html', {
                'error': 'Username sudah digunakan'
            })
        
        # Create user dengan role yang valid
        user = User(username=username, email=email, role=role)
        user.set_password(password)
        user.save()
        
        return redirect('main:login')
    
    return render(request, 'main/register.html')
```

### Security Benefits

- ✅ **Least Privilege Principle:** Setiap role hanya mendapat akses ke fitur yang diperlukan
- ✅ **Separation of Concerns:** PASSENGER tidak bisa accept rides, DRIVER tidak bisa rate rides
- ✅ **Admin Restriction:** ADMIN role tidak bisa di-register via public form, hanya manual creation
- ✅ **Automatic Enforcement:** Decorator otomatis check role sebelum view execution
- ✅ **Consistent Policy:** Semua protected views menggunakan decorator yang sama

## 4. Test Case Results
### Struktur Test Cases

Aplikasi diuji menggunakan test-case resmi pada file `Tugas3 Test case.xlsx`.
- **General TC (sheet "General TC")**: baris 1–14 (14 test cases yang berlaku untuk semua skenario)
- **Ride-Hailing Specific (sheet "S7 Ride-hailing")**: 3 test cases khusus untuk skenario ride-hailing

#### 4.1 Test Cases Spesifik Ride-Hailing (3 tests)

| No. | Test Case ID | Kerentanan | Skenario | Input | Status | 
|-----|--------------|------------|---------|-------|--------|
| 1 | TC-SQLi-04g | SQL Injection (CWE-89) | Pencarian Riwayat Perjalanan | `User ID: 5 OR 1=1` | ✅ PASS |
| 2 | TC-CI-04g | Code Injection / XSS (CWE-79) | Review / Catatan Pesanan | `<svg/onload=alert('xss')>` | ✅ PASS | 
| 3 | TC-CSRF-04g | CSRF (CWE-352) | Form Pemesanan / Cancel | POST tanpa CSRF token | ✅ PASS |

#### 4.2 General Test Cases (14 tests)

| No. | Test Case ID | Jenis | Deskripsi Singkat | Status |
|-----|--------------|-------|-------------------|--------|
| 1 | TC-SQLi-01 | SQL Injection | Login Bypass via SQL Injection (`' OR '1'='1' --`) | ✅ PASS |
| 2 | TC-SQLi-02 | SQL Injection | Data Extraction via Search (UNION-based) | ✅ PASS |
| 3 | TC-SQLi-03 | SQL Injection (White-box) | Verifikasi penggunaan parameterized queries / ORM | ✅ PASS |
| 4 | TC-CI-01 | Code Injection (XSS) | Script Tag Injection (`<script>alert('XSS')</script>`) | ✅ PASS |
| 5 | TC-CI-02 | Code Injection (HTML) | HTML Injection (`<h1>Hacked</h1><img ...>`) | ✅ PASS |
| 6 | TC-CI-03 | Code Injection (SSTI) | Template Injection (`{{7*7}}` / `{{config.SECRET_KEY}}`) | ✅ PASS |
| 7 | TC-BA-01 | Broken Authentication | Password Hashing Verification (no plaintext) | ✅ PASS |
| 8 | TC-BA-02 | Broken Authentication | Brute Force / Rate Limiting (6 attempts) | ✅ PASS |
| 9 | TC-BA-03 | Broken Authentication | Session Token Invalidation setelah logout | ✅ PASS |
| 10 | TC-BA-04 | Broken Authentication | Protected Page Access tanpa autentikasi | ✅ PASS |
| 11 | TC-BA-05 | Broken Authentication | Informasi Error yang Tidak Informatif (unified error messages) | ✅ PASS |
| 12 | TC-CSRF-01 | CSRF | Presence of CSRF tokens on forms | ✅ PASS |
| 13 | TC-CSRF-02 | CSRF | Invalid CSRF token rejected (HTTP 403) | ✅ PASS |
| 14 | TC-CSRF-03 | CSRF | Cross-origin form submission (no token) rejected | ✅ PASS |

**Overall Status:** ✅ **17/17 Test Cases PASSED** (14 General + 3 Ride-Hailing)

---

## 5. Panduan Instalasi

### Requirements
- Python 3.8+
- pip (Python package manager)
- Virtual Environment (venv/virtualenv recommended)

### Langkah-Langkah Instalasi

#### 1. Clone Repository
```bash
git clone https://gitlab.cs.ui.ac.id/pkpl26/48-ga-ada-ide/pkpl26_48_ga-ada-ide.git
cd pkpl26_48_ga-ada-ide
```

#### 2. Setup Virtual Environment
```bash
python -m venv env
.\env\Scripts\Activate.ps1
```

#### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

#### 4. Database Migration
```bash
python manage.py migrate
```

#### 5. Create Admin User (Optional)
```bash
python manage.py shell
>>> from main.models import User
>>> admin_user = User(username='admin1', email='admin@example.com', role='ADMIN')
>>> admin_user.set_password('SecurePass123')
>>> admin_user.save()
>>> exit()
```

#### 6. Run Development Server
```bash
python manage.py runserver 0.0.0.0:8000
```

#### 7. Akses Aplikasi
- **URL:** http://localhost:8000
- **Admin Panel:** http://localhost:8000/admin-panel/
- **Default Admin:** admin1 / SecurePass123 (jika dibuat)

---

## 6. Struktur Direktori Proyek

```
pkpl26_48_ga-ada-ide/
├── db.sqlite3                          # Database SQLite dengan data aplikasi
├── manage.py                           # Django management script
├── requirements.txt                    # Python dependencies list
├── README.md                           # Dokumentasi proyek (ini)
├── env/                                # Virtual environment directory
│   ├── pyvenv.cfg
│   ├── Include/
│   ├── Lib/site-packages/              # Installed packages (Django, requests, dll)
│   └── Scripts/
│       ├── Activate.ps1                # Virtual env activation script
│       └── python.exe
│
├── ga_ada_ide/                         # Django project configuration
│   ├── __init__.py
│   ├── settings.py                     # Security settings (CSRF, middleware, hashing)
│   ├── urls.py                         # Main URL router
│   ├── asgi.py                         # ASGI configuration
│   └── wsgi.py                         # WSGI configuration
│
└── main/                               # Main Django application
    ├── __init__.py
    ├── models.py                       # Database models
    │                                   #   - User (custom authentication)
    │                                   #   - DriverProfile
    │                                   #   - Ride
    │                                   #   - RideReview
    │                                   #   - LoginAttempt (rate limiting)
    │
    ├── views.py                        # View functions & security decorators
    │                                   #   - role_required decorator (RBAC)
    │                                   #   - login_required_custom decorator
    │                                   #   - Login dengan rate limiting
    │                                   #   - Ride workflow (create, accept, complete)
    │                                   #   - Admin panel
    │
    ├── forms.py                        # Form classes dengan input sanitization
    │                                   #   - RideRequestForm (strip_tags)
    │                                   #   - RideReviewForm (strip_tags)
    │                                   #   - RideHistorySearchForm
    │
    ├── urls.py                         # URL routing untuk 15+ endpoints
    │
    ├── admin.py                        # Django admin configuration
    ├── apps.py                         # App configuration
    ├── tests.py                        # Unit tests
    │
    ├── migrations/                     # Database migrations
    │   └── 0001_initial.py            # Initial migration (all models)
    │
    └── templates/main/                 # Django HTML templates
        ├── base.html                   # Base template dengan navbar & CSRF protection
        ├── login.html                  # Login form dengan CSRF token
        ├── register.html               # Registration form dengan role selection
        ├── dashboard.html              # User dashboard (role-specific content)
        ├── ride_create.html            # Create ride form dengan CSRF token
        ├── ride_history.html           # Ride history dengan search filter
        ├── ride_list.html              # Driver queue (pending rides list)
        ├── rate_ride.html              # Ride rating form dengan review sanitization
        ├── admin_panel.html            # Admin statistics dashboard
        └── static/                     # CSS/JS files (optional)
```

---

## 7. CWE References

Kerentanan yang ditangani dalam aplikasi ini:

| CWE ID | Judul | Implementasi Aman |
|--------|-------|-------------------|
| **CWE-89** | SQL Injection | Django ORM dengan parameterized queries |
| **CWE-79** | Cross-site Scripting (XSS) | strip_tags() + template auto-escaping |
| **CWE-352** | Cross-Site Request Forgery (CSRF) | CSRF token di semua POST forms |
| **CWE-256** | Plaintext Password Storage | PBKDF2 hashing (600k iterations) |
| **CWE-916** | Use of Password Hash With Insufficient Computational Effort | Rate limiting + PBKDF2 |

**Referensi:** https://cwe.mitre.org/

---

## 8. Security Best Practices Diterapkan

1. **Input Validation & Sanitization**
   - ✅ Form validation dengan Django Forms
   - ✅ HTML tag stripping dengan strip_tags()
   - ✅ Character escaping dengan escape()

2. **Authentication & Authorization**
   - ✅ Password hashing dengan PBKDF2
   - ✅ Rate limiting untuk prevent brute-force
   - ✅ Role-based access control (RBAC)
   - ✅ Session management dengan invalidation

3. **Data Protection**
   - ✅ ORM queries (no raw SQL strings)
   - ✅ Parameterized queries (automatic via ORM)
   - ✅ CSRF token di semua form POST

4. **Code Security**
   - ✅ Auto-escaping di templates (default ON)
   - ✅ Secure headers (SameSite cookies)
   - ✅ HTTPS-ready configuration

---

## 9. Demonstration Video & UI Screenshot

### Screenshots

**Home Page / Dashboard**
![Home Dashboard](static/images/Home.png)

**Rate Limiting Protection - Login Security**
![Rate Limiting Login](static/images/RateLimitingLogin.png)

**Video Demo:** [\[Link YouTube - Private/Unlisted\]](https://www.youtube.com/watch?v=YqNpSSlCuEA)
- **Durasi:** 10-15 menit
- **Konten:**
  1. Functional Demo (2 min) - Workflow perjalanan end-to-end
  2. Admin Panel (2 min) - Admin role dan statistik
  3. Test Case Execution (5 min) - Jalankan 17 test cases
  4. Security Explanation (5 min) - Diskusi 4 mitigasi keamanan

---

</details>

<details>

<summary>

# Unit Testing dan Pentesting Aplikasi Ride-Hailing (PKPL Tugas 4)

</summary>

## 1. Laporan Unit Testing

Pengujian unit (Unit Testing) berfokus pada validasi teknis dari kontrol keamanan yang telah diimplementasikan dalam kode sumber (White-box testing). Modul pengujian dijalankan secara otomatis menggunakan *framework* pengujian bawaan `django.test` untuk memastikan setiap mekanisme pertahanan bekerja secara terisolasi.

### 1.1 Skenario dan Hasil Pengujian Keamanan

Total **29 test cases** telah dijalankan dan seluruhnya **PASSED (100%)**.

![Hasil Unit Testing - 29 Tests](static/images/unit-test-results.png)

#### SQL Injection Prevention (CWE-89) — 5 Tests

| No | Fungsi Pengujian | Deskripsi Skenario | Status |
|:---:|---|---|:---:|
| 1 | `test_sqli_prevention_on_search` | Mengirimkan payload SQLi (`' OR '1'='1`) pada parameter pencarian riwayat perjalanan. Memverifikasi ORM memparameterisasi query dengan aman. | ✅ **PASS** |
| 2 | `test_sqli_login_bypass` | Mengirimkan payload SQL Injection bypass (`' OR '1'='1' --`, `admin' --`, `' OR 1=1 --`) pada form login. Memastikan tidak ada bypass autentikasi. | ✅ **PASS** |
| 3 | `test_sqli_union_payload_on_search` | Mengirimkan UNION-based SQLi payload (`' UNION SELECT * FROM users --`, dll.) pada fitur pencarian. Memastikan tidak ada data leakage. | ✅ **PASS** |
| 4 | `test_sqli_drop_table_payload` | Mengirimkan DROP TABLE payload (`'; DROP TABLE users; --`, dll.) pada fitur pencarian. Memverifikasi database tetap utuh setelah payload dikirim. | ✅ **PASS** |
| 5 | `test_sqli_on_register` | Mengirimkan SQLi payload destruktif pada form registrasi. Memverifikasi input disimpan sebagai literal string dan tidak memanipulasi query. | ✅ **PASS** |

#### Code Injection / XSS Prevention (CWE-79) — 6 Tests

| No | Fungsi Pengujian | Deskripsi Skenario | Status |
|:---:|---|---|:---:|
| 6 | `test_xss_prevention_on_ride_review` | Mengirimkan `<script>alert('Hacked')</script>` pada field review. Memverifikasi `strip_tags` menghilangkan tag HTML. | ✅ **PASS** |
| 7 | `test_xss_html_injection_on_review` | Mengirimkan variasi payload HTML/XSS (`<h1>Hacked</h1>`, `<img src=x onerror=...>`, `<svg/onload=...>`) pada review. Memastikan semua tag di-strip. | ✅ **PASS** |
| 8 | `test_xss_on_register_username` | Mengirimkan payload XSS pada field username saat registrasi. Memverifikasi username tersimpan tanpa tag HTML. | ✅ **PASS** |
| 9 | `test_xss_on_register_full_name` | Mengirimkan payload XSS pada field full_name saat registrasi. Memastikan input disanitasi. | ✅ **PASS** |
| 10 | `test_xss_on_ride_create` | Mengirimkan payload XSS pada field pickup dan dropoff location. Memverifikasi sanitasi input pada pembuatan perjalanan. | ✅ **PASS** |
| 11 | `test_template_injection` | Mengirimkan payload SSTI (`{{7*7}}`, `{{config}}`, `{{settings.SECRET_KEY}}`) pada fitur search. Memastikan template engine tidak mengeksekusi input. | ✅ **PASS** |

#### Broken Authentication Prevention (CWE-256/CWE-916) — 10 Tests

| No | Fungsi Pengujian | Deskripsi Skenario | Status |
|:---:|---|---|:---:|
| 12 | `test_password_hashing` | Memastikan password pengguna disimpan dalam bentuk hash PBKDF2, bukan plaintext. | ✅ **PASS** |
| 13 | `test_brute_force_rate_limiting` | Mensimulasikan serangan Brute-Force: 5x login gagal → percobaan ke-6 ditolak (rate limit 15 menit). | ✅ **PASS** |
| 14 | `test_session_invalidation_after_logout` | Login → logout → coba akses dashboard. Memastikan session di-invalidate setelah logout. | ✅ **PASS** |
| 15 | `test_protected_page_without_login` | Mengakses 6 halaman terproteksi tanpa autentikasi. Memastikan semua redirect ke halaman login. | ✅ **PASS** |
| 16 | `test_rbac_passenger_cannot_access_driver_views` | Passenger mencoba akses endpoint driver (queue, accept, start, complete ride). Semua ditolak (HTTP 403). | ✅ **PASS** |
| 17 | `test_rbac_driver_cannot_access_passenger_views` | Driver mencoba akses endpoint passenger (create, cancel, rate ride). Semua ditolak (HTTP 403). | ✅ **PASS** |
| 18 | `test_rbac_non_admin_cannot_access_admin_panel` | Passenger dan Driver mencoba akses admin panel. Keduanya ditolak (HTTP 403). | ✅ **PASS** |
| 19 | `test_login_valid_credentials` | Login dengan kredensial valid. Memastikan berhasil redirect ke dashboard. | ✅ **PASS** |
| 20 | `test_login_invalid_credentials` | Login dengan password salah. Memastikan mendapat pesan error yang seragam. | ✅ **PASS** |
| 21 | `test_login_after_logout_requires_reauth` | Login → logout → akses dashboard. Memastikan harus login ulang. | ✅ **PASS** |

#### CSRF Protection (CWE-352) — 8 Tests

| No | Fungsi Pengujian | Deskripsi Skenario | Status |
|:---:|---|---|:---:|
| 22 | `test_csrf_protection_on_cancel_ride` | POST cancel ride tanpa CSRF token. Ditolak (HTTP 403). | ✅ **PASS** |
| 23 | `test_csrf_protection_on_ride_create` | POST ride_create tanpa CSRF token. Ditolak (HTTP 403). | ✅ **PASS** |
| 24 | `test_csrf_protection_on_rate_ride` | POST rate_ride tanpa CSRF token. Ditolak (HTTP 403). | ✅ **PASS** |
| 25 | `test_csrf_protection_on_accept_ride` | POST accept_ride tanpa CSRF token. Ditolak (HTTP 403). | ✅ **PASS** |
| 26 | `test_csrf_protection_on_start_ride` | POST start_ride tanpa CSRF token. Ditolak (HTTP 403). | ✅ **PASS** |
| 27 | `test_csrf_protection_on_complete_ride` | POST complete_ride tanpa CSRF token. Ditolak (HTTP 403). | ✅ **PASS** |
| 28 | `test_csrf_protection_on_logout` | POST logout tanpa CSRF token. Ditolak (HTTP 403). | ✅ **PASS** |
| 29 | `test_csrf_protection_on_register` | POST register tanpa CSRF token. Ditolak (HTTP 403). | ✅ **PASS** |

### 1.2 Kesimpulan Unit Testing

Seluruh **29 skenario** pengujian unit keamanan berhasil dieksekusi tanpa ada kegagalan (**100% Pass Rate**). Cakupan pengujian meliputi:

- **SQL Injection (5 tests):** Login bypass, UNION-based, DROP TABLE, search, dan register — semua dicegah oleh Django ORM.
- **Code Injection / XSS (6 tests):** Script injection, HTML injection, SSTI pada review, registrasi, dan ride creation — semua disanitasi oleh `strip_tags()` dan auto-escaping.
- **Broken Authentication (10 tests):** Password hashing, rate limiting, session invalidation, RBAC, dan validasi kredensial — semua berfungsi sesuai desain.
- **CSRF (8 tests):** Seluruh 8 endpoint write (cancel, create, rate, accept, start, complete, logout, register) menolak request tanpa CSRF token.

Hal ini membuktikan bahwa mekanisme pertahanan di tingkat fungsi dan controller (`views.py`) telah bekerja secara efektif dan sesuai dengan desain secure coding.

---

## 2. Laporan Pentesting

Berbeda dengan unit testing, *pentesting* berfokus pada pengujian aplikasi secara Black-box ketika aplikasi sedang berjalan (*runtime*). Laporan ini mencakup semua tahapan pentesting yang diwajibkan: **Passive & Active Reconnaissance, Threat Modeling, Scanning & Enumeration, Exploitation & Testing, serta Reporting & Remediation.**

### 2.1 Passive & Active Reconnaissance

**🔍 Tool Utama yang Digunakan:**
- **OWASP ZAP**: Melakukan *passive scanning* melalui fitur *Manual Explore* dan *spidering* endpoint aplikasi web.
- `nmap`: Melakukan *active scanning* untuk memetakan port dan identifikasi *service* pada host target.

**👀 Hasil Reconnaissance Pasif (OWASP ZAP):**
Melalui pemantauan *traffic* menggunakan fitur *Manual Explore* ZAP (tanpa mengirimkan payload serangan), ditemukan beberapa informasi awal:
- **Target Utama:** Aplikasi web Django berjalan di `http://localhost:8000`.
- **Temuan ZAP (Passive Scan):**
  - 🔶 **Medium - Content Security Policy (CSP) Header Not Set:** Aplikasi tidak mendefinisikan CSP, sehingga berpotensi rentan terhadap eksekusi script tidak terpercaya (XSS) jika terdapat celah injeksi.
  - ⚠️ **Low - Server Leaks Version Information:** Web server membocorkan informasi versi melalui HTTP response header `"Server"`. Akses ke informasi ini dapat memudahkan penyerang mengidentifikasi kerentanan spesifik pada server.

**⚡ Hasil Reconnaissance Aktif (Nmap & ZAP):**
- **Nmap Port Scanning:** Dilakukan untuk mengidentifikasi *service* yang berjalan pada environment lokal menggunakan command `nmap -sV -p 8000 localhost`.
  - **Output Nmap:** `PORT: 8000/tcp | STATE: open | SERVICE: http | VERSION: WSGIServer 0.2 (Python 3.12.5)`
  - **Analisis:** Mengonfirmasi bahwa target berjalan menggunakan WSGIServer berbasis Python, memvalidasi asumsi bahwa target menggunakan framework Django.
- **ZAP Spidering:** Melakukan *spidering* / meng-crawl URL internal secara aktif untuk menemukan *endpoint* penting (seperti: form, *login*, *register*, *ride creation*, *rating*, dan *cancel*) serta mengidentifikasi parameter masukan pengguna.

**📸 Bukti Reconnaissance:**
 
![Hasil Nmap Scan](static/images/nmap-scan.png)
*Keterangan: Cuplikan hasil terminal saat melakukan port scanning dengan nmap.*

![Hasil ZAP Spidering](static/images/zap-spidering.png)
*Keterangan: Cuplikan hasil saat melakukan spidering dengan OWASP ZAP.*

### 2.2 Threat Modeling

Identifikasi ancaman untuk aplikasi ride-hailing ini:

**👥 Aktor Potensial:**
- Attacker tidak terautentikasi (Public)
- Pengguna biasa (PASSENGER)
- Sopir (DRIVER)
- Admin (ADMIN)

**💎 Aset Penting:**
- Kredensial pengguna (Username, Password, Email)
- Data perjalanan dan lokasi (Jemput/Dropoff)
- Privilege admin dan akses statistik global
- Session ID dan CSRF token

**🎯 Potensi Serangan (Threats):**
- **Broken Authentication:** Brute-force login atau bypass otentikasi.
- **CSRF (Cross-Site Request Forgery):** Men-submit aksi sensitif tanpa token yang valid.
- **SQL Injection:** Memanipulasi query database melalui field search atau filter.
- **Code Injection / XSS:** Memasukkan payload malicious ke review atau input pengguna lainnya.
- **Unauthorized Access:** Role escalation dan percobaan akses ke halaman admin.

### 2.3 Scanning & Enumeration

Pendekatan scanning mencakup pemeriksaan otomatis dan manual untuk empat area kerentanan utama yang diwajibkan:

**📊 Hasil Scanning dan Enumerasi:**
1. **Network Level:** `nmap` mengonfirmasi hanya port `8000` yang terbuka, tidak ada eksposur service database secara langsung.
![Hasil Nmap Scan](static/images/nmap-scan.png)

2. **Application Level:** OWASP ZAP menemukan endpoint berikut untuk diuji secara manual:
   - `/login/`, `/register/`, `/rides/create/`, `/rides/<id>/cancel/`, `/rides/<id>/rate/`
![Scanning with Zap](static/images/zap-scanning.png)

**🛡️ Verifikasi Mitigasi Awal:**
- **CSRF Protection:**
  - Semua form POST kritis terpantau memiliki token CSRF (`@csrf_protect`).
  - Request POST tanpa token mengembalikan `HTTP 403 Forbidden`.
- **Broken Authentication:**
  - Mekanisme login menggunakan rate limiting (maksimal 5 percobaan salah per 15 menit).
  - Password disimpan dengan hashing **PBKDF2**, bukan plaintext.
- **SQL Injection:**
  - Query yang menerima input menggunakan Django ORM dan `Q` objects.
  - Payload SQLi dasar (mis. `' OR '1'='1'`) tidak memanipulasi struktur query.
- **Code Injection / XSS:**
  - Input teks (seperti review) disanitasi menggunakan `strip_tags()` dan `escape()`.
  - Template engine auto-escaping aktif mencegah eksekusi script.

### 2.4 Exploitation & Testing

Eksploitasi dilakukan untuk memvalidasi keberadaan kerentanan pada aplikasi:

| Kerentanan | Skenario Pengujian | Input / Payload | Hasil | Status |
|------------|-------------------|-----------------|-------|--------|
| **SQL Injection** | Riwayat perjalanan / Pencarian | `' OR '1'='1' --` | Payload diperlakukan sebagai literal string, tidak ada modifikasi query | ✅ **Aman** |
| **CSRF** | Endpoint `cancel_ride` & `logout` | POST tanpa CSRF token | Ditolak oleh server (HTTP `403 Forbidden`), aksi dibatalkan | ✅ **Aman** |
| **Broken Authentication** | Halaman Login (Brute-force) | 6x percobaan login berturut-turut | Percobaan ke-6 ditolak sementara (Rate Limit 15 menit) | ✅ **Aman** |
| **Code Injection / XSS** | Form Review Pesanan | `<script>alert('Hacked')</script>` | Tag `<script>` di-strip, teks tidak dieksekusi di browser | ✅ **Aman** |

### 2.5 Reporting & Remediation

**📋 Temuan Utama (Pengujian Manual):**
- ✅ Aplikasi menunjukkan **mitigasi yang sangat kuat** untuk area kerentanan yang diuji:
  - **SQL Injection** dicegah penuh oleh penggunaan Django ORM.
  - **CSRF Protection** diimplementasikan dengan sempurna pada semua state-changing endpoint.
  - **Broken Authentication** dimitigasi efektif menggunakan kombinasi hashing PBKDF2 dan rate limiting.
  - **Code Injection / XSS** ditangani dengan baik melalui sanitasi backend dan auto-escaping di frontend.

**🔎 Analisis Temuan Pemindaian Otomatis (OWASP ZAP):**
Selain pengujian eksploitasi manual, pemindaian otomatis menghasilkan beberapa peringatan. Kerentanan ini belum diimplementasikan perbaikannya di *source code* karena lebih sesuai diterapkan pada konfigurasi *environment / server* di tahap *deployment (Production)*:

| Peringatan (Alert) | Risiko | Analisis Keamanan & Justifikasi | Saran Perbaikan (Remediation) |
|-------------------|--------|--------------------------------|-------------------------------|
| **Content Security Policy (CSP) Header Not Set** | 🔶 Medium | Server belum mendefinisikan header CSP yang membatasi eksekusi skrip dari sumber tidak terpercaya. | Tambahkan *middleware* CSP di Django (mis. `django-csp`) atau atur via *reverse proxy* (Nginx). |
| **Cookie No HttpOnly Flag** | ⚠️ Low | Cookie bawaan (seperti CSRF token) terdeteksi tidak memiliki flag `HttpOnly`. | Konfigurasikan `CSRF_COOKIE_HTTPONLY = True` dan `SESSION_COOKIE_HTTPONLY = True` di `settings.py` saat produksi. |
| **Server Leaks Version Information** | ⚠️ Low | Server development (WSGIServer) membocorkan informasi versi pada HTTP Header respons. | Gunakan web server produksi (Gunicorn/Nginx) yang secara otomatis menyembunyikan header "Server". |
| **User Controllable HTML Element Attribute** | ℹ️ Info | ZAP mencurigai input pengguna direfleksikan langsung ke elemen HTML (Potensi XSS). | ✅ **False Positive**: Input telah disanitasi backend (`strip_tags`) dan di-*escape* oleh *template* Django. |
| **Authentication / Session Management** | ℹ️ Info | ZAP mendeteksi request yang mengarah pada fitur manajemen sesi/otentikasi. | ✅ **Bukan Celah**: Ini mengonfirmasi bahwa fungsionalitas *tracking session* berjalan semestinya. |

**⚠️ Rekomendasi Tambahan (Security Enhancements):**
1. **Enkripsi Transport:** Gunakan **HTTPS/TLS** di lingkungan produksi untuk melindungi credential dan session cookie dari sniffing (Man-in-the-Middle attacks).
2. **Security Headers:** Terapkan header keamanan HTTP tambahan seperti `X-Frame-Options`, `X-Content-Type-Options`, dan `Content-Security-Policy (CSP)`.
3. **Strict Cookie Policies:** Perkuat keamanan session cookie dengan flag `Secure` dan `HttpOnly` di deployment nyata.
4. **Audit Logging:** Implementasikan audit trail terpusat untuk memantau perubahan status *ride* dan aktivitas login/logout kritis.
5. **Advanced Validation:** Pertimbangkan penambahan validasi *server-side* yang lebih ketat dengan *allowlist* untuk semua input string.

### 2.6 Kesimpulan

Aplikasi **telah lulus seluruh tahap pengujian** sesuai kasus penggunaan pada tugas ini. Fokus pentesting berhasil mengonfirmasi bahwa kendali keamanan (Code Injection, Broken Authentication, CSRF, dan SQL Injection) berfungsi sebagaimana mestinya dan mampu menahan serangan dasar hingga menengah. Untuk penerapan di lingkungan *production*, penerapan protokol HTTPS dan Security Headers menjadi prioritas selanjutnya sebagai *defense-in-depth*.

</details>