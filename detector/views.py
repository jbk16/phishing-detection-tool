from django.shortcuts import get_object_or_404, redirect, render

from .forms import EmailAnalysisForm
from .models import EmailScan
from .phishing_rules import analyze_email, get_recommended_actions


def home(request):
    """Display the form and create a saved scan after a valid submission."""
    if request.method == "POST":
        form = EmailAnalysisForm(request.POST)
        if form.is_valid():
            email_text = form.cleaned_data["email_text"]
            analysis = analyze_email(email_text)
            scan = EmailScan.objects.create(
                full_email_text=email_text,
                risk_score=analysis["score"],
                risk_level=analysis["risk_level"],
                detected_red_flags=analysis["red_flags"],
            )
            return redirect("detector:results", pk=scan.pk)
    else:
        form = EmailAnalysisForm()

    return render(request, "detector/home.html", {"form": form})


def results(request, pk):
    """Show a previously saved analysis result."""
    scan = get_object_or_404(EmailScan, pk=pk)
    context = {
        "scan": scan,
        "recommended_actions": get_recommended_actions(),
    }
    return render(request, "detector/results.html", context)


def scan_history(request):
    """List all scans in reverse chronological order."""
    scans = EmailScan.objects.all()
    return render(request, "detector/history.html", {"scans": scans})
