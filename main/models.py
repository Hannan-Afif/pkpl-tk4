from django.db import models
from django.contrib.auth.hashers import make_password, check_password
from django.core.validators import MinValueValidator, MaxValueValidator

class User(models.Model):
    """Custom User model for Ride-Hailing Platform"""
    ROLE_CHOICES = (
        ('PASSENGER', 'Passenger'),
        ('DRIVER', 'Driver'),
        ('ADMIN', 'Admin'),
    )
    
    username = models.CharField(max_length=150, unique=True)
    email = models.EmailField(unique=True)
    password = models.CharField(max_length=255)  # Stores hashed password
    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default='PASSENGER')
    full_name = models.CharField(max_length=255, blank=True)
    phone = models.CharField(max_length=20, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    is_active = models.BooleanField(default=True)
    
    class Meta:
        db_table = 'users'
    
    def __str__(self):
        return self.username
    
    def set_password(self, raw_password):
        """Hash and set password using Django's PBKDF2 (secure)"""
        self.password = make_password(raw_password)
    
    def check_password(self, raw_password):
        """Verify password against stored hash"""
        return check_password(raw_password, self.password)


class DriverProfile(models.Model):
    """Driver-specific information"""
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='driver_profile')
    vehicle_type = models.CharField(max_length=100, blank=True)
    vehicle_number = models.CharField(max_length=50, blank=True)
    rating = models.DecimalField(max_digits=3, decimal_places=2, default=0.0,
                                  validators=[MinValueValidator(0), MaxValueValidator(5)])
    num_ratings = models.IntegerField(default=0)
    is_available = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        db_table = 'driver_profiles'
    
    def __str__(self):
        return f"Driver: {self.user.full_name} ({self.rating}/5)"


class Ride(models.Model):
    """Ride/Order information"""
    STATUS_CHOICES = (
        ('PENDING', 'Waiting for Driver'),
        ('ACCEPTED', 'Driver Accepted'),
        ('IN_PROGRESS', 'Ride In Progress'),
        ('COMPLETED', 'Completed'),
        ('CANCELLED', 'Cancelled'),
    )
    
    passenger = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name='rides_as_passenger')
    driver = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='rides_as_driver')
    pickup_location = models.CharField(max_length=255)
    dropoff_location = models.CharField(max_length=255)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='PENDING')
    fare = models.DecimalField(max_digits=10, decimal_places=2, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    
    class Meta:
        db_table = 'rides'
    
    def __str__(self):
        return f"Ride {self.id}: {self.pickup_location} → {self.dropoff_location} ({self.status})"


class RideReview(models.Model):
    """Driver review/rating from passengers"""
    ride = models.OneToOneField(Ride, on_delete=models.CASCADE, related_name='review')
    rating = models.IntegerField(validators=[MinValueValidator(1), MaxValueValidator(5)])
    review_text = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        db_table = 'ride_reviews'
    
    def __str__(self):
        return f"Review for Ride {self.ride.id}: {self.rating}★"


class LoginAttempt(models.Model):
    """Track login attempts for rate limiting (TC-BA-02)"""
    username = models.CharField(max_length=150)
    timestamp = models.DateTimeField(auto_now_add=True)
    success = models.BooleanField(default=False)
    
    class Meta:
        db_table = 'login_attempts'
        indexes = [
            models.Index(fields=['username', 'timestamp']),
        ]
    
    def __str__(self):
        return f"{self.username} - {'Success' if self.success else 'Failed'}"
