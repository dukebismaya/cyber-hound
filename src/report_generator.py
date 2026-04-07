"""
CyberHound Report Generator
Generates professional forensic PDF reports.
"""

import io
import json
from pathlib import Path
from typing import Any, Optional
from datetime import datetime
from dataclasses import dataclass

# Optional reportlab imports with fallbacks
HAS_REPORTLAB = False

try:
    from reportlab.lib.pagesizes import letter as _letter, A4 as _A4 # type: ignore
    from reportlab.lib.styles import getSampleStyleSheet as _getSampleStyleSheet, ParagraphStyle as _ParagraphStyle
    from reportlab.lib.colors import HexColor as _HexColor, black as _black, white as _white, red as _red, green as _green, orange as _orange
    from reportlab.lib.units import inch as _inch # type: ignore
    from reportlab.platypus import (
        SimpleDocTemplate as _SimpleDocTemplate, Paragraph as _Paragraph, 
        Spacer as _Spacer, Table as _Table, TableStyle as _TableStyle,
        Image as _RLImage, PageBreak as _PageBreak, HRFlowable as _HRFlowable
    )
    from reportlab.lib.enums import TA_CENTER as _TA_CENTER, TA_LEFT as _TA_LEFT, TA_RIGHT as _TA_RIGHT # type: ignore
    HAS_REPORTLAB = True
except ImportError:
    _letter = None # type: ignore
    _A4 = None # type: ignore
    _getSampleStyleSheet = None
    _ParagraphStyle = None
    _HexColor = None
    _black = None
    _white = None
    _red = None
    _green = None
    _orange = None
    _inch = None # type: ignore
    _SimpleDocTemplate = None
    _Paragraph = None
    _Spacer = None
    _Table = None
    _TableStyle = None
    _RLImage = None
    _PageBreak = None
    _HRFlowable = None
    _TA_CENTER = None # type: ignore
    _TA_LEFT = None # type: ignore
    _TA_RIGHT = None # type: ignore

# Expose the imports with consistent names
letter = _letter
A4 = _A4
getSampleStyleSheet = _getSampleStyleSheet
ParagraphStyle = _ParagraphStyle
HexColor = _HexColor
black = _black
white = _white
red = _red
green = _green
orange = _orange
inch = _inch
SimpleDocTemplate = _SimpleDocTemplate
Paragraph = _Paragraph
Spacer = _Spacer
Table = _Table
TableStyle = _TableStyle
RLImage = _RLImage
PageBreak = _PageBreak
HRFlowable = _HRFlowable
TA_CENTER = _TA_CENTER
TA_LEFT = _TA_LEFT
TA_RIGHT = _TA_RIGHT

# Optional PIL import
HAS_PIL = False
Image = None
try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    pass


# ─────────────────────────────────────────────────────────────────────────────
# Color Scheme
# ─────────────────────────────────────────────────────────────────────────────

def _hex_color(code: str) -> Any:
    """Create HexColor if reportlab available, else return string."""
    if HAS_REPORTLAB and HexColor is not None:
        return HexColor(code)
    return code

COLORS: dict[str, Any] = {
    "primary": _hex_color("#00d4ff"),
    "secondary": _hex_color("#1a1f2e"),
    "danger": _hex_color("#ff0040"),
    "warning": _hex_color("#ffc107"),
    "success": _hex_color("#00ff88"),
    "text": _hex_color("#ffffff"),
    "muted": _hex_color("#8b949e"),
}


@dataclass
class ReportConfig:
    """Configuration for report generation."""
    title: str = "CyberHound Forensic Analysis Report"
    analyst_name: str = "CyberHound Automated Analysis"
    organization: str = ""
    case_number: str = ""
    include_technical: bool = True
    include_recommendations: bool = True
    include_hash_values: bool = True
    page_size: str = "letter"  # "letter" or "a4"


# ─────────────────────────────────────────────────────────────────────────────
# Report Generator
# ─────────────────────────────────────────────────────────────────────────────

class ForensicReportGenerator:
    """
    Generates professional PDF forensic reports.
    
    Creates detailed, court-ready documentation of forensic analysis
    findings including metadata, tampering indicators, and evidence hashes.
    """
    
    def __init__(self, config: Optional[ReportConfig] = None):
        """
        Initialize report generator.
        
        Args:
            config: Report configuration options
        """
        self.config = config or ReportConfig()
        self.elements: list[Any] = []
        self.styles: Any = None
        
        if HAS_REPORTLAB:
            self._setup_styles()
    
    def _get_style(self, name: str) -> Any:
        """Get a style by name, with None safety."""
        if self.styles is not None:
            return self.styles[name]
        return None
    
    def _setup_styles(self) -> None:
        """Setup custom paragraph styles."""
        if not HAS_REPORTLAB or getSampleStyleSheet is None or ParagraphStyle is None:
            return
        if HexColor is None or TA_CENTER is None or black is None:
            return
        
        self.styles = getSampleStyleSheet()
        
        # Title style
        self.styles.add(ParagraphStyle(
            name='CyberTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            textColor=HexColor("#00d4ff"),
            alignment=TA_CENTER,
        ))
        
        # Section header
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=14,
            spaceBefore=20,
            spaceAfter=10,
            textColor=HexColor("#00d4ff"),
            borderPadding=5,
        ))
        
        # Body text (sample stylesheet already includes BodyText in many versions)
        if 'BodyText' in self.styles.byName:
            body_text = self.styles['BodyText']
            body_text.parent = self.styles['Normal']
            body_text.fontSize = 10
            body_text.spaceAfter = 8
            body_text.textColor = black
        else:
            self.styles.add(ParagraphStyle(
                name='BodyText',
                parent=self.styles['Normal'],
                fontSize=10,
                spaceAfter=8,
                textColor=black,
            ))
        
        # Critical finding
        self.styles.add(ParagraphStyle(
            name='Critical',
            parent=self.styles['Normal'],
            fontSize=10,
            textColor=HexColor("#ff0040"),
            leftIndent=20,
        ))
        
        # Warning finding
        self.styles.add(ParagraphStyle(
            name='Warning',
            parent=self.styles['Normal'],
            fontSize=10,
            textColor=HexColor("#ff8c00"),
            leftIndent=20,
        ))
        
        # Code/hash style (also pre-defined in some ReportLab style sheets)
        if 'Code' in self.styles.byName:
            code_style = self.styles['Code']
            code_style.parent = self.styles['Normal']
            code_style.fontName = 'Courier'
            code_style.fontSize = 8
            code_style.leftIndent = 20
            code_style.textColor = HexColor("#333333")
            code_style.backColor = HexColor("#f5f5f5")
        else:
            self.styles.add(ParagraphStyle(
                name='Code',
                parent=self.styles['Normal'],
                fontName='Courier',
                fontSize=8,
                leftIndent=20,
                textColor=HexColor("#333333"),
                backColor=HexColor("#f5f5f5"),
            ))
    
    def generate(
        self,
        analysis_data: dict[str, Any],
        output_path: str | Path,
        image_path: Optional[str | Path] = None
    ) -> bool:
        """
        Generate PDF forensic report.
        
        Args:
            analysis_data: Combined analysis results
            output_path: Path for output PDF
            image_path: Optional path to original image for preview
            
        Returns:
            True if successful, False otherwise
        """
        if not HAS_REPORTLAB:
            raise ImportError("reportlab is required for PDF generation")
        
        # Ensure all required components are available
        if SimpleDocTemplate is None or A4 is None or letter is None:
            raise ImportError("reportlab components not properly loaded")
        if self.styles is None:
            raise RuntimeError("Styles not initialized - call _setup_styles first")
        
        self.elements = []
        output_path = Path(output_path)
        
        # Select page size
        page_size = A4 if self.config.page_size.lower() == 'a4' else letter
        
        # Create document
        doc = SimpleDocTemplate(
            str(output_path),
            pagesize=page_size,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=72
        )
        
        # Build report sections
        self._add_header()
        self._add_case_info(analysis_data)
        self._add_executive_summary(analysis_data)
        self._add_file_info(analysis_data)
        
        if self.config.include_hash_values:
            self._add_hash_section(analysis_data)
        
        self._add_findings_section(analysis_data)
        
        if self.config.include_technical:
            self._add_technical_section(analysis_data)
        
        if self.config.include_recommendations:
            self._add_recommendations(analysis_data)
        
        self._add_footer()
        
        # Generate PDF
        try:
            doc.build(self.elements)
            return True
        except Exception as e:
            print(f"Failed to generate report: {e}")
            return False
    
    def _add_header(self) -> None:
        """Add report header with logo and title."""
        if self.styles is None or Paragraph is None or ParagraphStyle is None:
            return
        if HexColor is None or TA_CENTER is None or HRFlowable is None:
            return
        
        # Title
        self.elements.append(Paragraph(
            "🛡️ CYBERHOUND",
            self.styles['CyberTitle']
        ))
        
        self.elements.append(Paragraph(
            "Digital Forensics Analysis Report",
            ParagraphStyle(
                'Subtitle',
                parent=self.styles['Normal'],
                fontSize=12,
                alignment=TA_CENTER,
                textColor=HexColor("#666666"),
                spaceAfter=20,
            )
        ))
        
        # Horizontal line
        self.elements.append(HRFlowable(
            width="100%",
            thickness=2,
            color=HexColor("#00d4ff"),
            spaceAfter=20
        ))
    
    def _add_case_info(self, data: dict) -> None:
        """Add case information section."""
        if self.styles is None or Paragraph is None or Table is None or TableStyle is None:
            return
        if HexColor is None or Spacer is None or inch is None:
            return
        
        self.elements.append(Paragraph("Case Information", self.styles['SectionHeader']))
        
        generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
        
        info_data = [
            ["Report Generated:", generated_at],
            ["Analyst:", self.config.analyst_name],
        ]
        
        if self.config.case_number:
            info_data.insert(0, ["Case Number:", self.config.case_number])
        
        if self.config.organization:
            info_data.append(["Organization:", self.config.organization])
        
        _inch = float(inch) if inch else 1.0  # Satisfy type checker
        table = Table(info_data, colWidths=[2*_inch, 4*_inch])
        table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TEXTCOLOR', (0, 0), (0, -1), HexColor("#00d4ff")),
        ]))
        
        self.elements.append(table)
        self.elements.append(Spacer(1, 20))
    
    def _add_executive_summary(self, data: dict) -> None:
        """Add executive summary with key findings."""
        if self.styles is None or Paragraph is None or Table is None or TableStyle is None:
            return
        if HexColor is None or Spacer is None or black is None:
            return
        
        self.elements.append(Paragraph("Executive Summary", self.styles['SectionHeader']))
        
        # Extract key metrics
        tamper_score = data.get('tamper_score', 0)
        risk_level = data.get('risk_level', 'UNKNOWN')
        red_flag_count = len(data.get('red_flags', []))
        
        # Risk indicator
        risk_color = {
            'CRITICAL': HexColor("#ff0040"),
            'HIGH': HexColor("#ff6b35"),
            'MEDIUM': HexColor("#ffc107"),
            'LOW': HexColor("#00ff88"),
        }.get(risk_level, black)
        
        summary_text = f"""
        The analyzed file has been assessed with a <b>tampering probability score of {tamper_score}%</b>, 
        indicating a <font color="{risk_color}">{risk_level}</font> risk level. 
        A total of <b>{red_flag_count} anomalies</b> were detected during analysis.
        """
        
        self.elements.append(Paragraph(summary_text.strip(), self.styles['BodyText']))
        
        # Summary table
        summary_data = [
            ["Metric", "Value", "Assessment"],
            ["Tamper Score", f"{tamper_score}%", risk_level],
            ["Red Flags", str(red_flag_count), "Critical" if red_flag_count > 3 else "Normal"],
            ["EXIF Present", "Yes" if data.get('has_exif') else "No", "OK" if data.get('has_exif') else "Warning"],
        ]
        
        _inch = float(inch) if inch else 1.0
        table = Table(summary_data, colWidths=[2*_inch, 2*_inch, 2*_inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), HexColor("#1a1f2e")),
            ('TEXTCOLOR', (0, 0), (-1, 0), HexColor("#00d4ff")),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, HexColor("#cccccc")),
            ('PADDING', (0, 0), (-1, -1), 8),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ]))
        
        self.elements.append(Spacer(1, 10))
        self.elements.append(table)
        self.elements.append(Spacer(1, 20))
    
    def _add_file_info(self, data: dict) -> None:
        """Add file information section."""
        if self.styles is None or Paragraph is None or Table is None or TableStyle is None:
            return
        if HexColor is None or Spacer is None or inch is None:
            return
        
        self.elements.append(Paragraph("File Information", self.styles['SectionHeader']))
        
        file_info = data.get('file_info', {})
        
        info_rows = [
            ["Property", "Value"],
            ["Filename", file_info.get('filename', 'N/A')],
            ["File Size", file_info.get('size_human', 'N/A')],
            ["Format Detected", data.get('detected_format', 'N/A')],
            ["Image Dimensions", file_info.get('dimensions', 'N/A')],
        ]
        
        # Add camera info if available
        exif = data.get('exif_data', {})
        if exif.get('camera_make'):
            info_rows.append(["Camera", f"{exif.get('camera_make')} {exif.get('camera_model', '')}"])
        if exif.get('software'):
            info_rows.append(["Software", exif.get('software')])
        if exif.get('datetime_original'):
            info_rows.append(["Capture Date", exif.get('datetime_original')])
        
        table = Table(info_rows, colWidths=[2*inch, 4*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), HexColor("#1a1f2e")),
            ('TEXTCOLOR', (0, 0), (-1, 0), HexColor("#00d4ff")),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, HexColor("#cccccc")),
            ('PADDING', (0, 0), (-1, -1), 6),
        ]))
        
        self.elements.append(table)
        self.elements.append(Spacer(1, 20))
    
    def _add_hash_section(self, data: dict) -> None:
        """Add cryptographic hash section."""
        if self.styles is None or Paragraph is None or Table is None or TableStyle is None:
            return
        if HexColor is None or Spacer is None or inch is None:
            return
        
        self.elements.append(Paragraph("Evidence Integrity (Hash Values)", self.styles['SectionHeader']))
        
        self.elements.append(Paragraph(
            "The following cryptographic hash values uniquely identify this file. "
            "Any modification to the file will result in different hash values.",
            self.styles['BodyText']
        ))
        
        hashes = data.get('hashes', {})
        
        if hashes:
            hash_data = [
                ["Algorithm", "Hash Value"],
                ["MD5", hashes.get('md5', 'N/A')],
                ["SHA-1", hashes.get('sha1', 'N/A')],
                ["SHA-256", hashes.get('sha256', 'N/A')],
            ]
            
            table = Table(hash_data, colWidths=[1*inch, 5*inch])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), HexColor("#1a1f2e")),
                ('TEXTCOLOR', (0, 0), (-1, 0), HexColor("#00d4ff")),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTNAME', (1, 1), (1, -1), 'Courier'),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
                ('GRID', (0, 0), (-1, -1), 1, HexColor("#cccccc")),
                ('PADDING', (0, 0), (-1, -1), 6),
            ]))
            
            self.elements.append(table)
        else:
            self.elements.append(Paragraph("Hash values not available.", self.styles['BodyText']))
        
        self.elements.append(Spacer(1, 20))
    
    def _add_findings_section(self, data: dict) -> None:
        """Add detailed findings section."""
        if self.styles is None or Paragraph is None or ParagraphStyle is None:
            return
        if HexColor is None or Spacer is None:
            return
        
        self.elements.append(Paragraph("Detailed Findings", self.styles['SectionHeader']))
        
        red_flags = data.get('red_flags', [])
        
        if not red_flags:
            self.elements.append(Paragraph(
                "✓ No significant anomalies detected. The file appears authentic.",
                ParagraphStyle('Success', parent=self.styles['BodyText'], textColor=HexColor("#00aa00"))
            ))
        else:
            for i, flag in enumerate(red_flags, 1):
                severity = flag.get('severity', 'info')
                category = flag.get('category', 'Unknown')
                message = flag.get('message', '')
                impact = flag.get('score_impact', 0)
                
                # Severity icon
                icon = {"critical": "🔴", "warning": "🟡", "info": "🔵"}.get(severity, "⚪")
                
                style = self.styles['Critical'] if severity == 'critical' else (
                    self.styles['Warning'] if severity == 'warning' else self.styles['BodyText']
                )
                
                self.elements.append(Paragraph(
                    f"<b>{icon} Finding #{i}: {category}</b>",
                    style
                ))
                self.elements.append(Paragraph(
                    f"{message} (Score Impact: +{impact}%)",
                    ParagraphStyle('FindingDetail', parent=self.styles['BodyText'], leftIndent=30)
                ))
                self.elements.append(Spacer(1, 5))
        
        self.elements.append(Spacer(1, 20))
    
    def _add_technical_section(self, data: dict) -> None:
        """Add technical details section."""
        if self.styles is None or Paragraph is None or PageBreak is None:
            return
        if Spacer is None:
            return
        
        self.elements.append(PageBreak())
        self.elements.append(Paragraph("Technical Analysis Details", self.styles['SectionHeader']))
        
        # JPEG Analysis
        jpeg_data = data.get('jpeg_analysis', {})
        if jpeg_data:
            self.elements.append(Paragraph("<b>JPEG Structure Analysis</b>", self.styles['BodyText']))
            
            jpeg_info = [
                f"• Structure Valid: {'Yes' if jpeg_data.get('structure_valid') else 'No'}",
                f"• Marker Count: {jpeg_data.get('marker_count', 'N/A')}",
                f"• Estimated Quality: {jpeg_data.get('estimated_quality', 'N/A')}%",
            ]
            
            for info in jpeg_info:
                self.elements.append(Paragraph(info, self.styles['BodyText']))
        
        # ELA Analysis
        ela_data = data.get('ela_analysis', {})
        if ela_data and ela_data.get('performed'):
            self.elements.append(Spacer(1, 10))
            self.elements.append(Paragraph("<b>Error Level Analysis (ELA)</b>", self.styles['BodyText']))
            
            ela_info = [
                f"• Max Difference: {ela_data.get('max_difference', 0):.2f}",
                f"• Mean Difference: {ela_data.get('mean_difference', 0):.2f}",
                f"• Suspicious Regions: {ela_data.get('suspicious_regions', 0)}",
                f"• Manipulation Likelihood: {ela_data.get('manipulation_likelihood', 'N/A')}",
            ]
            
            for info in ela_info:
                self.elements.append(Paragraph(info, self.styles['BodyText']))
        
        # AI Detection
        ai_data = data.get('ai_detection', {})
        if ai_data:
            self.elements.append(Spacer(1, 10))
            self.elements.append(Paragraph("<b>AI Generation Detection</b>", self.styles['BodyText']))
            
            ai_info = [
                f"• AI Generated: {'Yes' if ai_data.get('is_ai_generated') else 'No'}",
                f"• Confidence: {ai_data.get('confidence', 'N/A')}",
            ]
            
            if ai_data.get('detected_generator'):
                ai_info.append(f"• Detected Generator: {ai_data.get('detected_generator')}")
            
            for info in ai_info:
                self.elements.append(Paragraph(info, self.styles['BodyText']))
        
        self.elements.append(Spacer(1, 20))
    
    def _add_recommendations(self, data: dict) -> None:
        """Add recommendations section."""
        if self.styles is None or Paragraph is None or Spacer is None:
            return
        
        self.elements.append(Paragraph("Recommendations", self.styles['SectionHeader']))
        
        recommendations = data.get('recommendations', [])
        
        if recommendations:
            for i, rec in enumerate(recommendations, 1):
                self.elements.append(Paragraph(
                    f"{i}. {rec}",
                    self.styles['BodyText']
                ))
        else:
            self.elements.append(Paragraph(
                "No specific recommendations at this time.",
                self.styles['BodyText']
            ))
        
        self.elements.append(Spacer(1, 20))
    
    def _add_footer(self) -> None:
        """Add report footer."""
        if self.styles is None or Paragraph is None or HRFlowable is None:
            return
        if HexColor is None or Spacer is None:
            return
        
        self.elements.append(HRFlowable(
            width="100%",
            thickness=1,
            color=HexColor("#cccccc"),
            spaceBefore=30
        ))
        
        footer_text = f"""
        <para align="center">
        <font size="8" color="#666666">
        Generated by CyberHound Digital Forensics Tool v2.0<br/>
        This report is for investigative purposes only.<br/>
        {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
        </font>
        </para>
        """
        
        self.elements.append(Spacer(1, 10))
        self.elements.append(Paragraph(footer_text.strip(), self.styles['Normal']))


# ─────────────────────────────────────────────────────────────────────────────
# JSON Export
# ─────────────────────────────────────────────────────────────────────────────

def export_to_json(analysis_data: dict, output_path: str | Path) -> bool:
    """
    Export analysis results to JSON format.
    
    Args:
        analysis_data: Analysis results dictionary
        output_path: Output file path
        
    Returns:
        True if successful
    """
    try:
        output_path = Path(output_path)
        
        # Make data JSON serializable
        def make_serializable(obj):
            if hasattr(obj, '__dict__'):
                return {k: make_serializable(v) for k, v in obj.__dict__.items()}
            elif isinstance(obj, (list, tuple)):
                return [make_serializable(item) for item in obj]
            elif isinstance(obj, dict):
                return {k: make_serializable(v) for k, v in obj.items()}
            elif isinstance(obj, (int, float, str, bool, type(None))):
                return obj
            else:
                return str(obj)
        
        serializable_data = make_serializable(analysis_data)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(serializable_data, f, indent=2, ensure_ascii=False)
        
        return True
    except Exception as e:
        print(f"JSON export failed: {e}")
        return False


# ─────────────────────────────────────────────────────────────────────────────
# Convenience Functions
# ─────────────────────────────────────────────────────────────────────────────

def generate_pdf_report(
    analysis_data: dict,
    output_path: str | Path,
    config: Optional[ReportConfig] = None
) -> bool:
    """
    Convenience function to generate PDF report.
    
    Args:
        analysis_data: Combined analysis results
        output_path: Output PDF path
        config: Report configuration
        
    Returns:
        True if successful
    """
    generator = ForensicReportGenerator(config)
    return generator.generate(analysis_data, output_path)


# ─────────────────────────────────────────────────────────────────────────────
# Module Test
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Test with sample data
    sample_data = {
        "tamper_score": 65,
        "risk_level": "HIGH",
        "has_exif": True,
        "detected_format": "JPEG",
        "file_info": {
            "filename": "test_image.jpg",
            "size_human": "2.5 MB",
            "dimensions": "1920x1080"
        },
        "exif_data": {
            "camera_make": "Apple",
            "camera_model": "iPhone 14 Pro",
            "software": "Adobe Photoshop",
            "datetime_original": "2026:01:15 10:30:00"
        },
        "hashes": {
            "md5": "d41d8cd98f00b204e9800998ecf8427e",
            "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        },
        "red_flags": [
            {
                "severity": "critical",
                "category": "Software Signature",
                "message": "Image processed with Adobe Photoshop",
                "score_impact": 40
            },
            {
                "severity": "warning",
                "category": "Missing GPS",
                "message": "GPS coordinates stripped from smartphone image",
                "score_impact": 20
            }
        ],
        "recommendations": [
            "This image shows strong indicators of manipulation.",
            "Verify the authenticity with the alleged source device."
        ]
    }
    
    print("Generating test report...")
    
    config = ReportConfig(
        case_number="CASE-2026-001",
        analyst_name="Test Analyst",
        organization="Bismaya Labs"
    )
    
    if generate_pdf_report(sample_data, "test_report.pdf", config):
        print("✓ Report generated: test_report.pdf")
    else:
        print("✗ Report generation failed")
