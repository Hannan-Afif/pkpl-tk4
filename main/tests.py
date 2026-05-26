from django.test import TestCase, Client
from django.urls import reverse
from .models import User, Ride, RideReview, LoginAttempt
from django.utils import timezone
from datetime import timedelta

class SecurityUnitTests(TestCase):
    def setUp(self):
        self.client = Client(enforce_csrf_checks=True)
        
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
        
        # Setup Ride
        self.ride = Ride.objects.create(
            passenger=self.passenger,
            pickup_location='Fasilkom UI',
            dropoff_location='Stasiun PONDOK CINA',
            status='COMPLETED'
        )

    # 1. SQL Injection Prevention Test
    def test_sqli_prevention_on_search(self):
        """Memastikan pencarian riwayat perjalanan kebal SQLi (ORM Parameterization)"""
        session = self.client.session
        session['user_id'] = self.passenger.id
        session['role'] = 'PASSENGER'
        session.save()
        
        # Payload SQLi
        malicious_query = "' OR '1'='1"
        response = self.client.get(reverse('main:ride_history'), {'query': malicious_query})
        
        self.assertEqual(response.status_code, 200)
        self.assertFalse(any(ride.pickup_location == malicious_query for ride in response.context['rides']))

    # 2. Code Injection (XSS) Prevention Test
    def test_xss_prevention_on_ride_review(self):
        """Memastikan input review disanitasi dari tag HTML/Script"""
        session = self.client.session
        session['user_id'] = self.passenger.id
        session['role'] = 'PASSENGER'
        session.save()

        xss_payload = "<script>alert('Hacked')</script>Great Ride!"
        response = self.client.post(reverse('main:rate_ride', args=[self.ride.id]), {
            'rating': 5,
            'review_text': xss_payload
        })
        
        review = RideReview.objects.get(ride=self.ride)
        # Memastikan tag script dihilangkan oleh strip_tags di forms.py
        self.assertEqual(review.review_text, "alert('Hacked')Great Ride!")
        self.assertNotIn('<script>', review.review_text)

    # 3. Broken Authentication Test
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
            
        # Percobaan ke-6, Walaupun benar, harus ditolak karena rate limit
        response = self.client.post(reverse('main:login'), {
            'username': 'pass1',
            'password': 'SecurePass123'
        })
        
        self.assertContains(response, "Account temporarily locked")

    # 4. CSRF Protection Test
    def test_csrf_protection_on_cancel_ride(self):
        """Memastikan form POST membutuhkan CSRF Token"""
        # Buat ride pending
        pending_ride = Ride.objects.create(
            passenger=self.passenger,
            pickup_location='A', dropoff_location='B',
            status='PENDING'
        )
        
        session = self.client.session
        session['user_id'] = self.passenger.id
        session['role'] = 'PASSENGER'
        session.save()

        # Gunakan client standar tanpa CSRF token untuk memicu error 403
        client_no_csrf = Client(enforce_csrf_checks=True)
        client_no_csrf.cookies.load({'sessionid': self.client.cookies['sessionid'].value})
        response = client_no_csrf.post(f'/rides/{pending_ride.id}/cancel/')
        self.assertEqual(response.status_code, 403)