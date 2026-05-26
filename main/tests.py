from django.test import TestCase, Client
from django.urls import reverse
from .models import User, Ride, RideReview, LoginAttempt, DriverProfile
from django.utils import timezone
from datetime import timedelta

class SecurityUnitTests(TestCase):
    def setUp(self):
        # Setup User Passenger
        self.passenger = User.objects.create(
            username='pass1', email='pass1@test.com', role='PASSENGER'
        )
        self.passenger.set_password('SecurePass123')
        self.passenger.save()

        # Setup User Driver
        self.driver = User.objects.create(
            username='driver1', email='driver1@test.com', role='DRIVER'
        )
        self.driver.set_password('SecurePass123')
        self.driver.save()

        # Setup Admin
        self.admin = User.objects.create(
            username='admin1', email='admin1@test.com', role='ADMIN'
        )
        self.admin.set_password('SecurePass123')
        self.admin.save()

        # Setup DriverProfile for driver
        DriverProfile.objects.create(user=self.driver)

        # Setup Completed Ride
        self.completed_ride = Ride.objects.create(
            passenger=self.passenger,
            driver=self.driver,
            pickup_location='Fasilkom UI',
            dropoff_location='Stasiun PONDOK CINA',
            status='COMPLETED'
        )

        # Setup Pending Ride
        self.pending_ride = Ride.objects.create(
            passenger=self.passenger,
            pickup_location='Margonda',
            dropoff_location='Depok Baru',
            status='PENDING'
        )

        # Alias for backward compatibility with original tests
        self.ride = self.completed_ride

    def _login_passenger(self):
        session = self.client.session
        session['user_id'] = self.passenger.id
        session['username'] = self.passenger.username
        session['role'] = self.passenger.role
        session.save()

    def _login_driver(self):
        session = self.client.session
        session['user_id'] = self.driver.id
        session['username'] = self.driver.username
        session['role'] = self.driver.role
        session.save()

    def _login_admin(self):
        session = self.client.session
        session['user_id'] = self.admin.id
        session['username'] = self.admin.username
        session['role'] = self.admin.role
        session.save()

    # ==================== SQL INJECTION PREVENTION TESTS ====================

    def test_sqli_prevention_on_search(self):
        """Memastikan pencarian riwayat perjalanan kebal SQLi (ORM Parameterization)"""
        self._login_passenger()

        malicious_query = "' OR '1'='1"
        response = self.client.get(reverse('main:ride_history'), {'query': malicious_query})

        self.assertEqual(response.status_code, 200)
        rides = response.context.get('rides', [])
        for ride in rides:
            self.assertNotIn(malicious_query, ride.pickup_location)
            self.assertNotIn(malicious_query, ride.dropoff_location)

    def test_sqli_login_bypass(self):
        """Memastikan SQLi pada login tidak bisa bypass autentikasi"""
        sqli_payloads = [
            "' OR '1'='1' --",
            "' OR '1'='1' #",
            "admin' --",
            "' OR 1=1 --",
        ]
        for payload in sqli_payloads:
            response = self.client.post(reverse('main:login'), {
                'username': payload,
                'password': payload
            })
            self.assertEqual(response.status_code, 200)
            self.assertContains(response, 'Invalid username or password')

    def test_sqli_union_payload_on_search(self):
        """Memastikan UNION-based SQLi tidak bisa ekstrak data"""
        self._login_passenger()

        union_payloads = [
            "' UNION SELECT * FROM users --",
            "' UNION SELECT username,password FROM users --",
            "' UNION ALL SELECT 1,2,3,4,5 --",
        ]
        for payload in union_payloads:
            response = self.client.get(reverse('main:ride_history'), {'query': payload})
            self.assertEqual(response.status_code, 200)

    def test_sqli_drop_table_payload(self):
        """Memastikan DROP TABLE payload tidak bisa merusak database"""
        self._login_passenger()

        drop_payloads = [
            "'; DROP TABLE users; --",
            "'; DROP TABLE rides; --",
            "'; DROP TABLE login_attempts; --",
        ]
        for payload in drop_payloads:
            response = self.client.get(reverse('main:ride_history'), {'query': payload})
            self.assertEqual(response.status_code, 200)

        self.assertTrue(User.objects.filter(username='pass1').exists())
        self.assertTrue(Ride.objects.filter(id=self.completed_ride.id).exists())

    def test_sqli_on_register(self):
        """Memastikan SQLi pada register tidak bisa memanipulasi database"""
        sqli_payload = "'; DELETE FROM users; --"
        before_count = User.objects.count()
        response = self.client.post(reverse('main:register'), {
            'username': sqli_payload,
            'email': 'sqli_test@test.com',
            'password': 'SecurePass123',
            'password_confirm': 'SecurePass123',
            'role': 'PASSENGER',
            'full_name': sqli_payload
        })

        self.assertEqual(response.status_code, 302)

        user = User.objects.get(email='sqli_test@test.com')
        self.assertEqual(user.username, sqli_payload)
        self.assertEqual(user.role, 'PASSENGER')
        self.assertEqual(User.objects.count(), before_count + 1)
        self.assertTrue(User.objects.filter(username='pass1').exists())

    # ==================== CODE INJECTION / XSS PREVENTION TESTS ====================

    def test_xss_prevention_on_ride_review(self):
        """Memastikan input review disanitasi dari tag HTML/Script"""
        self._login_passenger()

        xss_payload = "<script>alert('Hacked')</script>Great Ride!"
        response = self.client.post(reverse('main:rate_ride', args=[self.ride.id]), {
            'rating': 5,
            'review_text': xss_payload
        })

        self.assertEqual(response.status_code, 302)

        review = RideReview.objects.get(ride=self.ride)
        self.assertNotIn('<script>', review.review_text)
        self.assertNotIn('</script>', review.review_text)

    def test_xss_html_injection_on_review(self):
        """Memastikan HTML injection pada review tidak dirender"""
        self._login_passenger()

        html_payloads = [
            "<h1>Hacked</h1>Nice ride",
            "<img src=x onerror=alert('XSS')>Great service",
            "<svg/onload=alert('xss')>",
            "<body onload=alert('XSS')>",
        ]
        for payload in html_payloads:
            response = self.client.post(reverse('main:rate_ride', args=[self.ride.id]), {
                'rating': 5,
                'review_text': payload
            })
            self.assertEqual(response.status_code, 302)

        reviews = RideReview.objects.all()
        for review in reviews:
            self.assertNotIn('<', review.review_text)
            self.assertNotIn('>', review.review_text)

    def test_xss_on_register_username(self):
        """Memastikan input username di register disanitasi dari XSS"""
        xss_payload = "<script>alert('XSS')</script>"
        response = self.client.post(reverse('main:register'), {
            'username': xss_payload + "user123",
            'email': 'xss_user@test.com',
            'password': 'SecurePass123',
            'password_confirm': 'SecurePass123',
            'role': 'PASSENGER',
            'full_name': 'Test User'
        })

        self.assertEqual(response.status_code, 302)

        user = User.objects.get(email='xss_user@test.com')
        self.assertNotIn('<script>', user.username)

    def test_xss_on_register_full_name(self):
        """Memastikan input full_name di register disanitasi dari XSS"""
        xss_payload = "<img src=x onerror=alert('XSS')>"
        response = self.client.post(reverse('main:register'), {
            'username': 'xssuser2',
            'email': 'xss2@test.com',
            'password': 'SecurePass123',
            'password_confirm': 'SecurePass123',
            'role': 'PASSENGER',
            'full_name': xss_payload
        })

        self.assertEqual(response.status_code, 302)

        user = User.objects.get(email='xss2@test.com')
        self.assertNotIn('<img', user.full_name)
        self.assertNotIn('onerror', user.full_name)

    def test_xss_on_ride_create(self):
        """Memastikan input pickup/dropoff di ride_create disanitasi dari XSS"""
        self._login_passenger()

        xss_payload = "<script>alert('XSS')</script>"
        response = self.client.post(reverse('main:ride_create'), {
            'pickup_location': xss_payload + " Campus",
            'dropoff_location': "Station " + xss_payload,
        })

        self.assertEqual(response.status_code, 302)

        ride = Ride.objects.filter(passenger=self.passenger).order_by('-created_at').first()
        self.assertIsNotNone(ride)
        self.assertNotIn('<script>', ride.pickup_location)
        self.assertNotIn('<script>', ride.dropoff_location)

    def test_template_injection(self):
        """Memastikan template injection (SSTI) tidak bisa ekstrak data"""
        self._login_passenger()

        ssti_payloads = [
            "{{7*7}}",
            "{{config}}",
            "{{request}}",
            "{{settings.SECRET_KEY}}",
        ]
        for payload in ssti_payloads:
            response = self.client.get(reverse('main:ride_history'), {'query': payload})
            self.assertEqual(response.status_code, 200)
            self.assertContains(response, payload)

        response = self.client.get(reverse('main:ride_history'), {'query': "{{7*7}}"})
        self.assertContains(response, 'value="{{7*7}}"')
        self.assertNotContains(response, 'django-insecure')

    # ==================== BROKEN AUTHENTICATION PREVENTION TESTS ====================

    def test_password_hashing(self):
        """Memastikan password tidak disimpan dalam bentuk plaintext"""
        user = User.objects.get(username='pass1')
        self.assertNotEqual(user.password, 'SecurePass123')
        self.assertTrue(user.check_password('SecurePass123'))

    def test_brute_force_rate_limiting(self):
        """Memastikan akun terkunci sementara setelah 5 kali gagal login"""
        for _ in range(5):
            self.client.post(reverse('main:login'), {
                'username': 'pass1',
                'password': 'WrongPassword'
            })

        response = self.client.post(reverse('main:login'), {
            'username': 'pass1',
            'password': 'SecurePass123'
        })

        self.assertContains(response, "Account temporarily locked")

    def test_session_invalidation_after_logout(self):
        """Memastikan session tidak valid setelah logout"""
        self._login_passenger()

        response = self.client.get(reverse('main:dashboard'))
        self.assertEqual(response.status_code, 200)

        response = self.client.post(reverse('main:logout'))
        self.assertEqual(response.status_code, 302)

        response = self.client.get(reverse('main:dashboard'))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse('main:login'), response.url)

    def test_protected_page_without_login(self):
        """Memastikan halaman terproteksi tidak bisa diakses tanpa login"""
        protected_urls = [
            reverse('main:dashboard'),
            reverse('main:profile'),
            reverse('main:ride_history'),
            reverse('main:ride_create'),
            reverse('main:driver_queue'),
            reverse('main:admin_panel'),
        ]
        for url in protected_urls:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 302, f"{url} should redirect to login")
            self.assertIn(reverse('main:login'), response.url)

    def test_rbac_passenger_cannot_access_driver_views(self):
        """Memastikan passenger tidak bisa akses endpoint khusus driver"""
        self._login_passenger()

        response = self.client.get(reverse('main:driver_queue'))
        self.assertEqual(response.status_code, 403)

        response = self.client.post(reverse('main:accept_ride', args=[self.pending_ride.id]))
        self.assertEqual(response.status_code, 403)

        response = self.client.post(reverse('main:start_ride', args=[self.pending_ride.id]))
        self.assertEqual(response.status_code, 403)

        response = self.client.post(reverse('main:complete_ride', args=[self.pending_ride.id]))
        self.assertEqual(response.status_code, 403)

    def test_rbac_driver_cannot_access_passenger_views(self):
        """Memastikan driver tidak bisa akses endpoint khusus passenger"""
        self._login_driver()

        response = self.client.get(reverse('main:ride_create'))
        self.assertEqual(response.status_code, 403)

        response = self.client.post(reverse('main:cancel_ride', args=[self.pending_ride.id]))
        self.assertEqual(response.status_code, 403)

        response = self.client.get(reverse('main:rate_ride', args=[self.ride.id]))
        self.assertEqual(response.status_code, 403)

    def test_rbac_non_admin_cannot_access_admin_panel(self):
        """Memastikan non-admin tidak bisa akses admin panel"""
        self._login_passenger()
        response = self.client.get(reverse('main:admin_panel'))
        self.assertEqual(response.status_code, 403)

        self._login_driver()
        response = self.client.get(reverse('main:admin_panel'))
        self.assertEqual(response.status_code, 403)

    def test_login_valid_credentials(self):
        """Memastikan login dengan kredensial valid berhasil"""
        response = self.client.post(reverse('main:login'), {
            'username': 'pass1',
            'password': 'SecurePass123'
        })
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse('main:dashboard'), response.url)

    def test_login_invalid_credentials(self):
        """Memastikan login dengan kredensial salah ditolak"""
        response = self.client.post(reverse('main:login'), {
            'username': 'pass1',
            'password': 'WrongPassword'
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Invalid username or password')

    def test_login_after_logout_requires_reauth(self):
        """Memastikan setelah logout harus login ulang untuk akses dashboard"""
        self._login_passenger()

        self.client.post(reverse('main:logout'))

        response = self.client.get(reverse('main:dashboard'))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse('main:login'), response.url)

    # ==================== CSRF PROTECTION TESTS ====================

    def test_csrf_protection_on_cancel_ride(self):
        """Memastikan form POST cancel ride membutuhkan CSRF Token"""
        self._login_passenger()

        client_no_csrf = Client(enforce_csrf_checks=True)
        client_no_csrf.cookies.load({'sessionid': self.client.cookies['sessionid'].value})
        response = client_no_csrf.post(reverse('main:cancel_ride', args=[self.pending_ride.id]))
        self.assertEqual(response.status_code, 403)

    def test_csrf_protection_on_ride_create(self):
        """Memastikan form POST ride_create membutuhkan CSRF Token"""
        self._login_passenger()

        client_no_csrf = Client(enforce_csrf_checks=True)
        client_no_csrf.cookies.load({'sessionid': self.client.cookies['sessionid'].value})
        response = client_no_csrf.post(reverse('main:ride_create'), {
            'pickup_location': 'A',
            'dropoff_location': 'B'
        })
        self.assertEqual(response.status_code, 403)

    def test_csrf_protection_on_rate_ride(self):
        """Memastikan form POST rate_ride membutuhkan CSRF Token"""
        self._login_passenger()

        client_no_csrf = Client(enforce_csrf_checks=True)
        client_no_csrf.cookies.load({'sessionid': self.client.cookies['sessionid'].value})
        response = client_no_csrf.post(reverse('main:rate_ride', args=[self.ride.id]), {
            'rating': 5,
            'review_text': 'Great ride'
        })
        self.assertEqual(response.status_code, 403)

    def test_csrf_protection_on_accept_ride(self):
        """Memastikan form POST accept_ride membutuhkan CSRF Token"""
        self._login_driver()

        client_no_csrf = Client(enforce_csrf_checks=True)
        client_no_csrf.cookies.load({'sessionid': self.client.cookies['sessionid'].value})
        response = client_no_csrf.post(reverse('main:accept_ride', args=[self.pending_ride.id]))
        self.assertEqual(response.status_code, 403)

    def test_csrf_protection_on_start_ride(self):
        """Memastikan form POST start_ride membutuhkan CSRF Token"""
        self._login_driver()

        self.pending_ride.driver = self.driver
        self.pending_ride.status = 'ACCEPTED'
        self.pending_ride.save()

        client_no_csrf = Client(enforce_csrf_checks=True)
        client_no_csrf.cookies.load({'sessionid': self.client.cookies['sessionid'].value})
        response = client_no_csrf.post(reverse('main:start_ride', args=[self.pending_ride.id]))
        self.assertEqual(response.status_code, 403)

    def test_csrf_protection_on_complete_ride(self):
        """Memastikan form POST complete_ride membutuhkan CSRF Token"""
        self._login_driver()

        self.pending_ride.driver = self.driver
        self.pending_ride.status = 'IN_PROGRESS'
        self.pending_ride.save()

        client_no_csrf = Client(enforce_csrf_checks=True)
        client_no_csrf.cookies.load({'sessionid': self.client.cookies['sessionid'].value})
        response = client_no_csrf.post(reverse('main:complete_ride', args=[self.pending_ride.id]))
        self.assertEqual(response.status_code, 403)

    def test_csrf_protection_on_logout(self):
        """Memastikan form POST logout membutuhkan CSRF Token"""
        self._login_passenger()

        client_no_csrf = Client(enforce_csrf_checks=True)
        client_no_csrf.cookies.load({'sessionid': self.client.cookies['sessionid'].value})
        response = client_no_csrf.post(reverse('main:logout'))
        self.assertEqual(response.status_code, 403)

    def test_csrf_protection_on_register(self):
        """Memastikan form POST register membutuhkan CSRF Token"""
        client_no_csrf = Client(enforce_csrf_checks=True)
        response = client_no_csrf.post(reverse('main:register'), {
            'username': 'newuser',
            'email': 'new@test.com',
            'password': 'SecurePass123',
            'password_confirm': 'SecurePass123',
            'role': 'PASSENGER',
        })
        self.assertEqual(response.status_code, 403)
