from django.shortcuts import render, redirect, get_object_or_404
from django.http import HttpResponse
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_protect
from django.utils import timezone
from django.utils.html import strip_tags
from django.db.models import Q
from functools import wraps
from datetime import timedelta

from .models import User, DriverProfile, Ride, RideReview, LoginAttempt
from .forms import RideRequestForm, RideReviewForm, RideHistorySearchForm


def role_required(*allowed_roles):
    """Decorator to check if user has required role"""
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            if not hasattr(request, 'user_obj'):
                return redirect('main:login')
            
            if request.user_obj.role not in allowed_roles:
                return HttpResponse("Access Denied: You don't have permission to access this page.", status=403)
            
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator


def login_required_custom(view_func):
    """Decorator to check if user is authenticated"""
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if 'user_id' not in request.session:
            return redirect('main:login')
        
        try:
            request.user_obj = User.objects.get(id=request.session['user_id'])
        except User.DoesNotExist:
            request.session.flush()
            return redirect('main:login')
        
        return view_func(request, *args, **kwargs)
    return wrapper


@require_http_methods(["GET", "POST"])
@csrf_protect
def register(request):
    """User registration view - SECURE"""
    if request.method == 'POST':
        username = strip_tags(request.POST.get('username', '').strip())
        email = strip_tags(request.POST.get('email', '').strip())
        password = request.POST.get('password', '')
        password_confirm = request.POST.get('password_confirm', '')
        role = request.POST.get('role', 'PASSENGER')
        full_name = strip_tags(request.POST.get('full_name', '').strip())
        
        # Validation
        errors = []
        if not username or len(username) < 3:
            errors.append("Username must be at least 3 characters")
        if not email or '@' not in email:
            errors.append("Invalid email address")
        if not password or len(password) < 6:
            errors.append("Password must be at least 6 characters")
        if password != password_confirm:
            errors.append("Passwords don't match")
        if role not in ['PASSENGER', 'DRIVER']:
            errors.append("Invalid role selected")
        
        if User.objects.filter(username=username).exists():
            errors.append("Username already taken")
        if User.objects.filter(email=email).exists():
            errors.append("Email already registered")
        
        if errors:
            return render(request, 'main/register.html', {'errors': errors})
        
        # Create user with HASHED password (SECURE - TC-BA-01)
        user = User.objects.create(
            username=username,
            email=email,
            role=role,
            full_name=full_name
        )
        user.set_password(password)  # Hash password using PBKDF2
        user.save()
        
        # Create driver profile if role is DRIVER
        if role == 'DRIVER':
            DriverProfile.objects.create(user=user)
        
        return redirect('main:login')
    
    return render(request, 'main/register.html')


@require_http_methods(["GET", "POST"])
@csrf_protect
def login(request):
    """User login view with rate limiting - SECURE (TC-BA-02)"""
    if request.method == 'POST':
        username = strip_tags(request.POST.get('username', '').strip())
        password = request.POST.get('password', '')
        
        if not username or not password:
            return render(request, 'main/login.html', {'error': 'Username and password required'})
        
        # Check rate limiting - SQL INJECTION VULNERABLE IF NOT USING ORM
        # SECURE: Using Django ORM (parameterized query)
        five_min_ago = timezone.now() - timedelta(minutes=15)
        recent_attempts = LoginAttempt.objects.filter(
            username=username,
            timestamp__gte=five_min_ago,
            success=False
        ).count()
        
        if recent_attempts >= 5:
            return render(request, 'main/login.html', {
                'error': 'Account temporarily locked due to too many failed login attempts. Try again in 15 minutes.'
            })
        
        # SECURE: Use Django ORM (parameterized query, not raw SQL)
        user = User.objects.filter(username=username).first()
        
        # Check password using secure comparison
        if user and user.check_password(password):
            # Reset failed attempts
            LoginAttempt.objects.filter(username=username, success=False).delete()
            
            # Record successful login
            LoginAttempt.objects.create(username=username, success=True)
            
            # Set session
            request.session['user_id'] = user.id
            request.session['username'] = user.username
            request.session['role'] = user.role
            
            return redirect('main:dashboard')
        else:
            # Record failed attempt
            LoginAttempt.objects.create(username=username, success=False)
            
            return render(request, 'main/login.html', {'error': 'Invalid username or password'})
    
    return render(request, 'main/login.html')


@login_required_custom
@require_http_methods(["POST"])
@csrf_protect
def logout(request):
    """User logout - SECURE (TC-BA-03)"""
    # Invalidate session (SECURE: session destroyed server-side)
    request.session.flush()
    return redirect('main:login')


@login_required_custom
def dashboard(request):
    """User dashboard - shows role-based content"""
    user = request.user_obj
    
    context = {
        'user': user,
        'role': user.role,
    }
    
    if user.role == 'PASSENGER':
        # Show passenger stats
        context['active_rides'] = Ride.objects.filter(
            passenger=user,
            status__in=['PENDING', 'ACCEPTED', 'IN_PROGRESS']
        ).count()
        context['completed_rides'] = Ride.objects.filter(
            passenger=user,
            status='COMPLETED'
        ).count()
    
    elif user.role == 'DRIVER':
        # Show driver stats
        context['active_rides'] = Ride.objects.filter(
            driver=user,
            status__in=['ACCEPTED', 'IN_PROGRESS']
        ).count()
        context['completed_rides'] = Ride.objects.filter(
            driver=user,
            status='COMPLETED'
        ).count()
        context['rating'] = user.driver_profile.rating
    elif user.role == 'ADMIN':
        context['total_users'] = User.objects.count()
        context['total_passengers'] = User.objects.filter(role='PASSENGER').count()
        context['total_drivers'] = User.objects.filter(role='DRIVER').count()
        context['total_rides'] = Ride.objects.count()
        context['pending_rides'] = Ride.objects.filter(status='PENDING').count()
    
    return render(request, 'main/dashboard.html', context)


@login_required_custom
def profile(request):
    """User profile page"""
    user = request.user_obj
    return render(request, 'main/profile.html', {'user': user})


@login_required_custom
@role_required('ADMIN')
def admin_panel(request):
    """Admin overview with global stats and recent records."""
    context = {
        'total_users': User.objects.count(),
        'total_passengers': User.objects.filter(role='PASSENGER').count(),
        'total_drivers': User.objects.filter(role='DRIVER').count(),
        'total_admins': User.objects.filter(role='ADMIN').count(),
        'total_rides': Ride.objects.count(),
        'pending_rides': Ride.objects.filter(status='PENDING').count(),
        'completed_rides': Ride.objects.filter(status='COMPLETED').count(),
        'recent_users': User.objects.order_by('-created_at')[:5],
        'recent_rides': Ride.objects.order_by('-created_at')[:5],
    }
    return render(request, 'main/admin_panel.html', context)


@login_required_custom
@role_required('PASSENGER')
@require_http_methods(["GET", "POST"])
@csrf_protect
def ride_create(request):
    """Passenger creates a ride request."""
    if request.method == 'POST':
        form = RideRequestForm(request.POST)
        if form.is_valid():
            Ride.objects.create(
                passenger=request.user_obj,
                pickup_location=form.cleaned_data['pickup_location'],
                dropoff_location=form.cleaned_data['dropoff_location'],
                status='PENDING',
            )
            return redirect('main:ride_history')
    else:
        form = RideRequestForm()

    return render(request, 'main/ride_create.html', {'form': form})


@login_required_custom
def ride_history(request):
    """Show ride history with safe ORM filtering."""
    user = request.user_obj
    search_form = RideHistorySearchForm(request.GET or None)
    ride_filter = {}

    if user.role == 'PASSENGER':
        ride_filter['passenger'] = user
    elif user.role == 'DRIVER':
        ride_filter['driver'] = user
    else:
        ride_filter = {}

    rides = Ride.objects.filter(**ride_filter).order_by('-created_at') if ride_filter else Ride.objects.none()

    if search_form.is_valid() and search_form.cleaned_data.get('query'):
        query = search_form.cleaned_data['query']
        if query.isdigit():
            rides = rides.filter(id=int(query))
        else:
            rides = rides.filter(
                Q(pickup_location__icontains=query) |
                Q(dropoff_location__icontains=query)
            )

    reviewed_ride_ids = list(
        RideReview.objects.filter(ride__in=rides).values_list('ride_id', flat=True)
    )

    return render(request, 'main/ride_history.html', {
        'rides': rides,
        'user_role': user.role,
        'reviewed_ride_ids': reviewed_ride_ids,
        'search_form': search_form,
    })


@login_required_custom
@role_required('DRIVER')
def driver_queue(request):
    """Driver view of available ride requests."""
    rides = Ride.objects.filter(status='PENDING').order_by('-created_at')
    return render(request, 'main/ride_list.html', {'rides': rides})


@login_required_custom
@role_required('DRIVER')
@require_http_methods(["POST"])
@csrf_protect
def accept_ride(request, ride_id):
    """Driver accepts a pending ride."""
    ride = get_object_or_404(Ride, id=ride_id)
    if ride.status != 'PENDING':
        return HttpResponse('Ride is no longer available.', status=400)

    ride.driver = request.user_obj
    ride.status = 'ACCEPTED'
    ride.save(update_fields=['driver', 'status'])
    return redirect('main:driver_queue')


@login_required_custom
@role_required('DRIVER')
@require_http_methods(["POST"])
@csrf_protect
def start_ride(request, ride_id):
    """Driver starts an accepted ride."""
    ride = get_object_or_404(Ride, id=ride_id, driver=request.user_obj)
    if ride.status != 'ACCEPTED':
        return HttpResponse('Ride cannot be started in its current state.', status=400)

    ride.status = 'IN_PROGRESS'
    ride.save(update_fields=['status'])
    return redirect('main:driver_queue')


@login_required_custom
@role_required('DRIVER')
@require_http_methods(["POST"])
@csrf_protect
def complete_ride(request, ride_id):
    """Driver completes an in-progress ride."""
    ride = get_object_or_404(Ride, id=ride_id, driver=request.user_obj)
    if ride.status != 'IN_PROGRESS':
        return HttpResponse('Ride cannot be completed in its current state.', status=400)

    ride.status = 'COMPLETED'
    ride.completed_at = timezone.now()
    ride.save(update_fields=['status', 'completed_at'])
    return redirect('main:driver_queue')


@login_required_custom
@role_required('PASSENGER')
@require_http_methods(["POST"])
@csrf_protect
def cancel_ride(request, ride_id):
    """Passenger cancels their pending ride."""
    ride = get_object_or_404(Ride, id=ride_id, passenger=request.user_obj)
    if ride.status != 'PENDING':
        return HttpResponse('Only pending rides can be cancelled.', status=400)

    ride.status = 'CANCELLED'
    ride.save(update_fields=['status'])
    return redirect('main:ride_history')


@login_required_custom
@role_required('PASSENGER')
@require_http_methods(["GET", "POST"])
@csrf_protect
def rate_ride(request, ride_id):
    """Passenger rates a completed ride."""
    ride = get_object_or_404(Ride, id=ride_id, passenger=request.user_obj)
    if ride.status != 'COMPLETED':
        return HttpResponse('You can only rate completed rides.', status=400)

    review = getattr(ride, 'review', None)

    if request.method == 'POST':
        form = RideReviewForm(request.POST)
        if form.is_valid():
            review_text = form.cleaned_data['review_text']
            existing_review = getattr(ride, 'review', None)
            review_obj, created = RideReview.objects.update_or_create(
                ride=ride,
                defaults={
                    'rating': form.cleaned_data['rating'],
                    'review_text': review_text,
                },
            )

            if ride.driver and hasattr(ride.driver, 'driver_profile'):
                profile = ride.driver.driver_profile
                total_rating = profile.rating * profile.num_ratings
                if existing_review:
                    total_rating -= existing_review.rating
                else:
                    profile.num_ratings += 1

                total_rating += review_obj.rating
                if profile.num_ratings > 0:
                    profile.rating = total_rating / profile.num_ratings
                profile.save(update_fields=['rating', 'num_ratings'])

            return redirect('main:ride_history')
    else:
        form = RideReviewForm(initial={
            'rating': review.rating if review else 5,
            'review_text': review.review_text if review else '',
        })

    return render(request, 'main/rate_ride.html', {'form': form, 'ride': ride, 'review': review})
