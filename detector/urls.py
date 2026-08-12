from django.urls import path

from . import views


app_name = "detector"

urlpatterns = [
    path("", views.home, name="home"),
    path("results/<int:pk>/", views.results, name="results"),
    path("history/", views.scan_history, name="history"),
]
