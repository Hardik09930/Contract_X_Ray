"""Contract X-Ray: contract text extraction and basic risk analysis.

This is a screening tool, not a legal opinion. A flagged clause is a prompt for
closer review; it does not prove that a company or contract is unlawful.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

# These libraries are optional at import time so the dashboard can still start
# when one scanning feature is not installed. The related feature will return
# a clear installation message when the user tries to use it.
try:
    import fitz  # PyMuPDF
except ImportError:
    fitz = None

try:
    import requests
except ImportError:
    requests = None


# Keep processing bounded so a very large upload or URL cannot consume too
# much memory/time on a small Render instance.
MAX_TEXT_LENGTH = 200_000
MAX_PDF_PAGES = 80
MAX_URL_BYTES = 2 * 1024 * 1024
MAX_URL_REDIRECTS = 3
REQUEST_TIMEOUT = (5, 12)


# Each category is counted only once in the final score. The score is a
# transparent screening indicator, not a legal finding.
RISK_RULES = [
    {
        "category": "data_sale",
        "title": "Personal data may be sold",
        "points": 22,
        "patterns": [
            r"sell(?:s|ing)?\s+(?:your\s+)?personal\s+(?:data|information)",
            r"personal\s+(?:data|information)\s+(?:may\s+be|will\s+be)\s+sold",
            r"monetiz(?:e|es|ing)\s+(?:your\s+)?personal\s+(?:data|information)",
        ],
        "explanation": "The wording may allow the company to sell or monetize personal information.",
        "impact": "Your information could be shared for commercial purposes beyond providing the service.",
        "action": "Ask what information is sold, to whom, and how to opt out where the law allows it.",
    },
    {
        "category": "data_sharing",
        "title": "Broad third-party data sharing",
        "points": 14,
        "patterns": [
            r"share\s+(?:your\s+)?personal\s+(?:data|information)\s+with\s+(?:our\s+)?(?:third parties|partners|affiliates)",
            r"disclos(?:e|es|ure)\s+(?:your\s+)?personal\s+(?:data|information)\s+to\s+(?:third parties|partners|affiliates)",
            r"third[- ]party\s+partners\s+for\s+(?:marketing|advertising)",
        ],
        "explanation": "The wording appears to permit personal information to be shared with outside organisations.",
        "impact": "More organisations may receive or process your information. The purpose and controls matter.",
        "action": "Check the privacy policy and ask which partners receive data and whether you can opt out.",
    },
    {
        "category": "arbitration",
        "title": "Mandatory arbitration",
        "points": 16,
        "patterns": [
            r"all\s+disputes\s+(?:shall|must|will)\s+be\s+resolved\s+(?:exclusively\s+)?(?:through|by)\s+(?:binding\s+)?arbitration",
            r"binding\s+arbitration",
            r"waive\s+(?:the\s+right\s+to\s+)?(?:a\s+)?trial\s+by\s+jury",
        ],
        "explanation": "The clause may require disputes to be handled through arbitration instead of an ordinary court process.",
        "impact": "The process, cost, location and available remedies may differ from going to court.",
        "action": "Check the arbitration rules, location, costs and whether an opt-out period is provided.",
    },
    {
        "category": "class_action_waiver",
        "title": "Class-action waiver",
        "points": 12,
        "patterns": [
            r"waive\s+(?:your\s+)?right\s+to\s+(?:participate\s+in\s+)?(?:any\s+)?class\s+action",
            r"class\s+action\s+waiver",
            r"claims\s+must\s+be\s+brought\s+on\s+an\s+individual\s+basis",
        ],
        "explanation": "The clause may restrict your ability to bring or join a group claim.",
        "impact": "It may be harder to pursue a low-value claim together with other affected customers.",
        "action": "Check whether the waiver applies in your location and whether any exceptions are listed.",
    },
    {
        "category": "auto_renewal",
        "title": "Automatic renewal or recurring billing",
        "points": 12,
        "patterns": [
            r"automatically\s+renew(?:s|ed|ing)?",
            r"auto(?:matic)?[- ]renew(?:al)?",
            r"charged\s+(?:automatically\s+)?(?:each|every)\s+(?:month|year|billing period)",
            r"recurring\s+(?:subscription|payment|billing)",
        ],
        "explanation": "The subscription or payment may continue automatically unless you cancel it.",
        "impact": "You could be charged again after a trial or at the end of a billing period.",
        "action": "Confirm the renewal date, price, reminder process and exact cancellation steps.",
    },
    {
        "category": "cancellation_difficulty",
        "title": "Cancellation may be restricted",
        "points": 12,
        "patterns": [
            r"cancel(?:lation)?\s+only\s+(?:by|through|via)\s+(?:calling|telephone|phone)",
            r"cancell?ation\s+requests?\s+must\s+be\s+made\s+in\s+writing",
            r"no\s+(?:online|self[- ]service)\s+cancell?ation",
            r"minimum\s+(?:commitment|term|subscription period)\s+of\s+\d+\s+months",
        ],
        "explanation": "The wording may make cancellation less convenient or require a minimum commitment.",
        "impact": "You may need extra time or effort to stop future charges.",
        "action": "Find the precise cancellation method, notice period and any minimum-term charge.",
    },
    {
        "category": "no_refund",
        "title": "Refunds may be limited",
        "points": 10,
        "patterns": [
            r"no\s+refunds?\s+(?:will\s+be\s+)?(?:given|issued|provided)",
            r"all\s+(?:payments|fees|charges)\s+are\s+non[- ]refundable",
            r"payments?\s+are\s+non[- ]refundable",
            r"no\s+refund\s+under\s+any\s+circumstances",
        ],
        "explanation": "The wording appears to restrict or exclude refunds.",
        "impact": "You may not get money back if you cancel or stop using the service, subject to applicable law.",
        "action": "Check exceptions, trial terms and any consumer rights that apply in your location.",
    },
    {
        "category": "unilateral_changes",
        "title": "Company can change terms unilaterally",
        "points": 12,
        "patterns": [
            r"modify\s+(?:these\s+)?terms\s+at\s+any\s+time",
            r"change\s+(?:these\s+)?terms\s+without\s+prior\s+notice",
            r"right\s+to\s+change\s+(?:the\s+)?terms\s+(?:at\s+any\s+time|without notice)",
            r"continued\s+use\s+(?:of\s+the\s+service\s+)?constitutes\s+acceptance",
        ],
        "explanation": "The company may be able to change contract terms, with limited notice or by continued use.",
        "impact": "Your obligations or the service conditions could change after you sign up.",
        "action": "Check how changes are announced and whether you can reject changes by cancelling without penalty.",
    },
    {
        "category": "price_change",
        "title": "Company can increase prices or fees",
        "points": 12,
        "patterns": [
            r"fees?\s+(?:may|can)\s+be\s+changed\s+at\s+any\s+time",
            r"prices?\s+(?:may|can)\s+increase\s+without\s+prior\s+notice",
            r"right\s+to\s+(?:modify|change|increase)\s+(?:our\s+)?(?:prices|fees|charges)",
            r"additional\s+charges?\s+may\s+apply",
        ],
        "explanation": "The wording may allow prices, fees or additional charges to change.",
        "impact": "The total cost could become higher than the amount shown when you signed up.",
        "action": "Ask for the full fee schedule, notice period and your right to cancel after a price change.",
    },
    {
        "category": "penalties",
        "title": "Late fees or additional penalties",
        "points": 10,
        "patterns": [
            r"late\s+(?:payment\s+)?fees?",
            r"penalt(?:y|ies)\s+for\s+(?:late|missed)\s+payment",
            r"default\s+interest\s+(?:at|of)",
            r"additional\s+interest\s+and\s+penalt(?:y|ies)",
        ],
        "explanation": "The contract mentions late-payment fees, default interest or penalties.",
        "impact": "Missing a payment or deadline could increase the amount you owe.",
        "action": "Confirm the amount, calculation method, grace period and maximum applicable charges.",
    },
    {
        "category": "liability_limit",
        "title": "Company limits its liability",
        "points": 10,
        "patterns": [
            r"in\s+no\s+event\s+shall\s+(?:the\s+)?company\s+be\s+liable",
            r"company\s+shall\s+not\s+be\s+liable\s+for\s+any\s+indirect",
            r"total\s+liability\s+shall\s+not\s+exceed",
            r"services?\s+(?:are\s+)?provided\s+['\"]?as\s+is['\"]?",
        ],
        "explanation": "The wording attempts to limit the company's responsibility for certain losses or problems.",
        "impact": "It may limit the compensation or remedies you can seek if something goes wrong.",
        "action": "Check the exclusions, liability cap and any exceptions for negligence or data incidents.",
    },
    {
        "category": "account_termination",
        "title": "Company can suspend or terminate an account",
        "points": 8,
        "patterns": [
            r"terminate\s+(?:your\s+)?account\s+at\s+any\s+time",
            r"suspend\s+(?:your\s+)?account\s+without\s+notice",
            r"terminate\s+(?:the\s+)?service\s+for\s+any\s+reason",
        ],
        "explanation": "The company may have broad power to suspend or close an account.",
        "impact": "You could lose access to the service or stored content with limited warning.",
        "action": "Check the reasons for suspension, notice requirements, appeal process and data export options.",
    },
]


class _PageTextParser(HTMLParser):
    """Extract visible page text without executing or loading page scripts."""

    BLOCKED_TAGS = {"script", "style", "noscript", "svg", "head"}
    NEWLINE_TAGS = {
        "p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4",
        "section", "article", "header", "footer", "blockquote",
    }

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.blocked_depth = 0

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in self.BLOCKED_TAGS:
            self.blocked_depth += 1
        elif self.blocked_depth == 0 and tag in self.NEWLINE_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in self.BLOCKED_TAGS and self.blocked_depth:
            self.blocked_depth -= 1
        elif self.blocked_depth == 0 and tag in self.NEWLINE_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if self.blocked_depth == 0 and data.strip():
            self.parts.append(data.strip())


def get_dependency_status() -> dict[str, bool]:
    """Report whether optional document and URL scanning libraries are loaded."""
    return {
        "pdf_scanning": fitz is not None,
        "url_scanning": requests is not None,
    }


def _clean_text(text: str) -> str:
    """Normalize extracted text and enforce a safe maximum length."""
    text = text.replace("\x00", " ")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n[ \t]*\n[ \t]*\n+", "\n\n", text)
    return text.strip()[:MAX_TEXT_LENGTH]


def _ocr_image(image):
    """Read text from a PIL image when Tesseract is installed."""
    try:
        import pytesseract
    except ImportError as exc:
        raise RuntimeError(
            "OCR is not installed. Add pytesseract and the Tesseract system package to enable screenshot scanning."
        ) from exc

    try:
        return pytesseract.image_to_string(image)
    except Exception as exc:
        raise RuntimeError(
            "Could not run OCR. Make sure the Tesseract OCR application is installed on the server."
        ) from exc


def _extract_text_from_pdf_bytes(pdf_bytes: bytes) -> str:
    """Extract text from PDF bytes. OCR is attempted for scanned pages."""
    if fitz is None:
        raise RuntimeError(
            "PDF scanning requires PyMuPDF. Install it in this Python environment with: "
            "python -m pip install PyMuPDF"
        )

    try:
        document = fitz.open(stream=pdf_bytes, filetype="pdf")
    except Exception as exc:
        raise ValueError("The uploaded file is not a valid or readable PDF.") from exc

    extracted_parts = []
    try:
        if document.is_encrypted:
            raise ValueError("This PDF is password-protected. Upload an unlocked PDF.")

        for page_number in range(min(len(document), MAX_PDF_PAGES)):
            page = document.load_page(page_number)
            page_text = page.get_text("text").strip()

            # Scanned PDFs often contain images instead of selectable text.
            if len(page_text) < 20:
                try:
                    from PIL import Image
                    import io

                    pixmap = page.get_pixmap(matrix=fitz.Matrix(2, 2), alpha=False)
                    image = Image.open(io.BytesIO(pixmap.tobytes("png")))
                    page_text = _ocr_image(image).strip()
                except RuntimeError:
                    # Keep going so a PDF with some readable pages can still work.
                    page_text = page_text or ""
                except ImportError:
                    page_text = page_text or ""

            if page_text:
                extracted_parts.append(page_text)

    finally:
        document.close()

    result = _clean_text("\n\n".join(extracted_parts))
    if not result:
        raise ValueError(
            "No readable text was found in this PDF. It may be image-only; OCR support may need to be enabled."
        )
    return result


def extract_text_from_pdf(file_path: str | Path) -> str:
    """Extract readable text from an uploaded PDF file."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError("The uploaded PDF file could not be found.")

    try:
        pdf_bytes = path.read_bytes()
    except OSError as exc:
        raise ValueError("The PDF file could not be opened.") from exc

    if len(pdf_bytes) > 15 * 1024 * 1024:
        raise ValueError("PDF is too large. Please upload a file smaller than 15 MB.")

    return _extract_text_from_pdf_bytes(pdf_bytes)


def extract_text_from_image(file_path: str | Path) -> str:
    """Extract text from a screenshot or image using OCR."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError("The uploaded image could not be found.")

    try:
        from PIL import Image
        with Image.open(path) as image:
            image = image.convert("RGB")
            result = _clean_text(_ocr_image(image))
    except ImportError as exc:
        raise RuntimeError("Image scanning requires Pillow and pytesseract.") from exc
    except OSError as exc:
        raise ValueError("The uploaded image is not valid or could not be opened.") from exc

    if not result:
        raise ValueError("No readable text was found in this image.")
    return result


def _is_public_url(url: str) -> bool:
    """Reject local/private network destinations to reduce SSRF risk."""
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"}:
            return False
        if not parsed.hostname or parsed.username or parsed.password:
            return False

        hostname = parsed.hostname.lower().rstrip(".")
        if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".localhost"):
            return False

        # Check literal IPs directly; otherwise resolve the hostname and reject
        # the URL if any returned address is not globally routable.
        try:
            addresses = [ipaddress.ip_address(hostname)]
        except ValueError:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            addresses = [ipaddress.ip_address(record[4][0]) for record in records]

        return bool(addresses) and all(address.is_global for address in addresses)
    except (ValueError, OSError, socket.gaierror):
        return False


def extract_text_from_url(url: str) -> str:
    """Extract visible text from a public web page or a PDF URL.

    Only public HTTP/HTTPS destinations are accepted. Redirects are checked
    one by one, response size is limited, and page scripts are never executed.
    """
    if requests is None:
        raise RuntimeError(
            "Website scanning requires the requests package. Install it with: "
            "python -m pip install requests"
        )

    current_url = (url or "").strip()
    if not current_url:
        raise ValueError("Please enter a website URL.")

    session = requests.Session()
    session.trust_env = False
    headers = {"User-Agent": "ContractXRay/1.0 (contract text extraction)"}
    response = None

    try:
        for redirect_number in range(MAX_URL_REDIRECTS + 1):
            if not _is_public_url(current_url):
                raise ValueError("Only public HTTP or HTTPS website URLs are allowed.")

            response = session.get(
                current_url,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                stream=True,
            )

            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")
                response.close()
                if not location or redirect_number >= MAX_URL_REDIRECTS:
                    raise ValueError("The website redirected too many times.")
                current_url = urljoin(current_url, location)
                continue

            response.raise_for_status()
            content_type = response.headers.get("Content-Type", "").lower()
            content_length = response.headers.get("Content-Length")
            if content_length and content_length.isdigit() and int(content_length) > MAX_URL_BYTES:
                raise ValueError("The page is too large to scan (maximum 2 MB).")

            downloaded = bytearray()
            for chunk in response.iter_content(chunk_size=16_384):
                if not chunk:
                    continue
                downloaded.extend(chunk)
                if len(downloaded) > MAX_URL_BYTES:
                    raise ValueError("The page is too large to scan (maximum 2 MB).")

            if "application/pdf" in content_type or current_url.lower().endswith(".pdf"):
                return _extract_text_from_pdf_bytes(bytes(downloaded))

            if "text/html" in content_type or b"<html" in downloaded[:1000].lower():
                parser = _PageTextParser()
                parser.feed(downloaded.decode(response.encoding or "utf-8", errors="replace"))
                result = _clean_text(" ".join(parser.parts))
            else:
                result = _clean_text(downloaded.decode(response.encoding or "utf-8", errors="replace"))

            if not result:
                raise ValueError("No readable page text was found at this URL.")
            return result

        raise ValueError("Could not open the website URL.")
    except requests.RequestException as exc:
        raise ValueError("Could not read this website. Check the URL and try again.") from exc
    finally:
        if response is not None:
            response.close()
        session.close()


def _find_matching_sentence(text: str, pattern: str) -> str:
    """Return a short text excerpt around the first matching risk phrase."""
    sentences = re.split(r"(?<=[.!?])\s+|\n+", text)
    for sentence in sentences:
        cleaned_sentence = re.sub(r"\s+", " ", sentence).strip()
        if cleaned_sentence and re.search(pattern, cleaned_sentence, flags=re.IGNORECASE):
            return cleaned_sentence[:700]

    # Fallback for clauses split across sentence boundaries.
    match = re.search(pattern, text, flags=re.IGNORECASE)
    if match:
        start = max(0, match.start() - 180)
        end = min(len(text), match.end() + 300)
        return re.sub(r"\s+", " ", text[start:end]).strip()[:700]
    return ""


def explain_risk_clause(clause_text: str, category: str) -> dict:
    """Explain one detected clause in plain English."""
    for rule in RISK_RULES:
        if rule["category"] == category:
            return {
                "title": rule["title"],
                "explanation": rule["explanation"],
                "impact": rule["impact"],
                "suggested_action": rule["action"],
                "clause": (clause_text or "")[:700],
            }

    return {
        "title": "Clause needs review",
        "explanation": "This wording may deserve a closer look.",
        "impact": "Its effect depends on the full agreement and applicable law.",
        "suggested_action": "Read the surrounding section and ask the company to clarify it.",
        "clause": (clause_text or "")[:700],
    }


def find_risk_clauses(text: str) -> list[dict]:
    """Find possible consumer-risk clauses using transparent text patterns."""
    if not isinstance(text, str) or not text.strip():
        return []

    searchable_text = _clean_text(text)
    findings = []

    for rule in RISK_RULES:
        matched_clause = ""
        for pattern in rule["patterns"]:
            matched_clause = _find_matching_sentence(searchable_text, pattern)
            if matched_clause:
                break

        if matched_clause:
            explanation = explain_risk_clause(matched_clause, rule["category"])
            findings.append({
                "category": rule["category"],
                "title": rule["title"],
                "severity": "High" if rule["points"] >= 16 else "Medium" if rule["points"] >= 10 else "Low",
                "points": rule["points"],
                **explanation,
            })

    findings.sort(key=lambda item: item["points"], reverse=True)
    return findings


def calculate_risk_score(findings: list[dict]) -> int:
    """Calculate a 0-100 screening score, counting each category once."""
    category_points = {}
    for finding in findings or []:
        category = finding.get("category")
        points = finding.get("points", 0)
        if category and isinstance(points, (int, float)):
            category_points[category] = max(category_points.get(category, 0), int(points))

    return min(100, sum(category_points.values()))


def _get_risk_level(score: int) -> str:
    if score >= 75:
        return "Very High"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Moderate"
    return "Low"


def generate_protection_email(company_name: str, findings: list[dict]) -> str:
    """Create an editable email draft; it is never sent automatically."""
    company = (company_name or "the company").strip()[:100] or "the company"
    categories = {item.get("category") for item in (findings or [])}

    requests_to_make = []
    if "data_sale" in categories or "data_sharing" in categories:
        requests_to_make.append(
            "Please explain what personal data is collected and shared, identify the relevant third parties and purposes, and tell me how to opt out of any optional sharing or sale."
        )
    if "auto_renewal" in categories or "cancellation_difficulty" in categories:
        requests_to_make.append(
            "Please confirm my renewal date, the amount and frequency of future charges, and the exact steps required to cancel automatic renewal."
        )
    if "no_refund" in categories or "price_change" in categories or "penalties" in categories:
        requests_to_make.append(
            "Please provide the applicable fee, refund and price-change terms, including any notice period and exceptions."
        )
    if "arbitration" in categories or "class_action_waiver" in categories:
        requests_to_make.append(
            "Please clarify the dispute-resolution process, any available opt-out, and the rights or remedies that may be affected."
        )

    if not requests_to_make:
        requests_to_make.append(
            "Please clarify the terms that apply to my account and explain any available privacy, cancellation and dispute-resolution choices."
        )

    request_text = "\n\n".join(f"{index}. {item}" for index, item in enumerate(requests_to_make, start=1))
    return (
        f"Subject: Request for clarification and available account options\n\n"
        f"Hello {company} Support Team,\n\n"
        "I am reviewing the terms that apply to my account and would like written clarification on the following points:\n\n"
        f"{request_text}\n\n"
        "Please also tell me how I can exercise any applicable privacy, cancellation or data-deletion rights. "
        "Please do not treat this message as confirmation that I accept any new terms or charges.\n\n"
        "Thank you,\n"
        "[Your name]"
    )


def analyze_contract(text: str, company_name: str = "") -> dict:
    """Run the complete analysis and return data ready for the Flask API."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("No contract text was provided for analysis.")

    cleaned_text = _clean_text(text)
    findings = find_risk_clauses(cleaned_text)
    score = calculate_risk_score(findings)

    if not findings:
        summary = "No matching red-flag patterns were found. This does not guarantee that the contract is risk-free."
    else:
        summary = f"Found {len(findings)} possible risk area(s). Review the highlighted clauses before agreeing."

    return {
        "company_name": (company_name or "").strip()[:100],
        "risk_score": score,
        "risk_level": _get_risk_level(score),
        "summary": summary,
        "total_flags": len(findings),
        "findings": findings,
        "protection_email": generate_protection_email(company_name, findings),
        "disclaimer": (
            "This automated scan is for general information only, not legal advice. "
            "A flagged clause may be common or lawful depending on the context and applicable law. "
            "Review the full agreement before making a decision."
        ),
    }
