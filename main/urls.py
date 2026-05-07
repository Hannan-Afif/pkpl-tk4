from django.urls import path
from . import views

app_name = 'main'

urlpatterns = [
    path('', views.dashboard, name='index'),
    path('register/', views.register, name='register'),
    path('login/', views.login, name='login'),
    path('logout/', views.logout, name='logout'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('profile/', views.profile, name='profile'),
    path('rides/', views.ride_history, name='ride_history'),
    path('rides/new/', views.ride_create, name='ride_create'),
    path('driver/rides/', views.driver_queue, name='driver_queue'),
    path('driver/rides/<int:ride_id>/accept/', views.accept_ride, name='accept_ride'),
    path('rides/<int:ride_id>/rate/', views.rate_ride, name='rate_ride'),
]