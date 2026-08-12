from django.test import TestCase
from django.urls import reverse

from .models import EmailScan
from .phishing_rules import analyze_email, extract_urls, get_risk_level


class PhishingRulesTests(TestCase):
    def test_benign_email_is_low_risk(self):
        result = analyze_email(
            "Hi Jordan, the meeting notes are attached. See you Tuesday."
        )

        self.assertEqual(result["score"], 0)
        self.assertEqual(result["risk_level"], "Low Risk")
        self.assertEqual(result["red_flags"], [])

    def test_multiple_rules_score_once_and_cap_at_100(self):
        email = """
        Dear customer, urgent: act now. Your account will be closed.
        Verify your account with your username and password. Confirm your bank
        account and credit card at http://192.0.2.1/secure-login.
        You won a free gift. Claim your prize at https://bit.ly/example.
        """

        result = analyze_email(email)
        names = {flag["name"] for flag in result["red_flags"]}

        self.assertEqual(result["score"], 100)
        self.assertEqual(result["risk_level"], "High Risk")
        self.assertIn("Urgent language", names)
        self.assertIn("Credential request", names)
        self.assertIn("Generic greeting", names)
        self.assertIn("Payment or personal information request", names)
        self.assertIn("Suspicious link or URL", names)
        self.assertIn("Shortened URL", names)
        self.assertIn("Threatening language", names)
        self.assertIn("Reward or prize language", names)

    def test_url_extraction_removes_sentence_punctuation(self):
        urls = extract_urls(
            "Open https://example.com/login, then see www.example.org/test."
        )

        self.assertEqual(
            urls,
            ["https://example.com/login", "www.example.org/test"],
        )

    def test_bare_shortened_url_triggers_both_link_rules(self):
        result = analyze_email("Use bit.ly/example to review the document.")
        names = {flag["name"] for flag in result["red_flags"]}

        self.assertEqual(result["score"], 45)
        self.assertEqual(result["risk_level"], "Medium Risk")
        self.assertIn("Suspicious link or URL", names)
        self.assertIn("Shortened URL", names)

    def test_risk_level_boundaries(self):
        self.assertEqual(get_risk_level(29), "Low Risk")
        self.assertEqual(get_risk_level(30), "Medium Risk")
        self.assertEqual(get_risk_level(59), "Medium Risk")
        self.assertEqual(get_risk_level(60), "High Risk")
        self.assertEqual(get_risk_level(100), "High Risk")


class EmailScanModelTests(TestCase):
    def test_preview_is_generated_from_normalized_email_text(self):
        scan = EmailScan.objects.create(
            full_email_text="Hello\n\n   world " + ("x" * 200),
            risk_score=0,
            risk_level="Low Risk",
            detected_red_flags=[],
        )

        self.assertEqual(len(scan.email_preview), 150)
        self.assertTrue(scan.email_preview.startswith("Hello world"))


class DetectorViewTests(TestCase):
    def test_home_page_loads(self):
        response = self.client.get(reverse("detector:home"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(
            response, "Phishing Email Detection and Risk Scoring Tool"
        )

    def test_valid_submission_saves_scan_and_redirects_to_results(self):
        response = self.client.post(
            reverse("detector:home"),
            {"email_text": "Dear user, urgent: verify your account password now."},
        )

        scan = EmailScan.objects.get()
        self.assertRedirects(
            response,
            reverse("detector:results", kwargs={"pk": scan.pk}),
        )
        self.assertEqual(scan.risk_score, 50)
        self.assertEqual(scan.risk_level, "Medium Risk")

    def test_blank_submission_does_not_create_scan(self):
        response = self.client.post(
            reverse("detector:home"),
            {"email_text": "   "},
        )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Paste an email before starting the analysis.")
        self.assertFalse(EmailScan.objects.exists())

    def test_history_displays_saved_scan(self):
        EmailScan.objects.create(
            full_email_text="Final warning: you will lose access.",
            risk_score=15,
            risk_level="Low Risk",
            detected_red_flags=[
                {
                    "name": "Threatening language",
                    "points": 15,
                    "evidence": "you will lose access, final warning",
                }
            ],
        )

        response = self.client.get(reverse("detector:history"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Final warning")
        self.assertContains(response, "Threatening language")
