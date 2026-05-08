from django.urls import path
from . import views

app_name = 'main'

urlpatterns = [
    path('', views.dashboard, name='index'),
    path('register/', views.register, name='register'),
    path('login/', views.login, name='login'),
    path('logout/', views.logout, name='logout'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('admin-panel/', views.admin_panel, name='admin_panel'),
    path('profile/', views.profile, name='profile'),
    path('rides/', views.ride_history, name='ride_history'),
    path('rides/new/', views.ride_create, name='ride_create'),
    path('rides/<int:ride_id>/cancel/', views.cancel_ride, name='cancel_ride'),
    path('driver/rides/', views.driver_queue, name='driver_queue'),
    path('driver/rides/<int:ride_id>/accept/', views.accept_ride, name='accept_ride'),
    path('driver/rides/<int:ride_id>/start/', views.start_ride, name='start_ride'),
    path('driver/rides/<int:ride_id>/complete/', views.complete_ride, name='complete_ride'),
    path('rides/<int:ride_id>/rate/', views.rate_ride, name='rate_ride'),
]