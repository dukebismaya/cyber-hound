"""
CyberHound Logic Engine
Analyzes metadata and hex data to detect image tampering.
"""

from typing import Any
from dataclasses import dataclass, field


# ─────────────────────────────────────────────────────────────────────────────
# Known Software Signatures
# ─────────────────────────────────────────────────────────────────────────────

# Image editing software that indicates potential manipulation
IMAGE_EDITING_SOFTWARE = [
    "Adobe Photoshop",
    "Photoshop",
    "GIMP",
    "Paint.NET",
    "Affinity Photo",
    "Corel PaintShop",
    "Pixelmator",
    "Lightroom",
    "Adobe Lightroom",
    "Snapseed",
    "Pixlr",
    "Canva",
    "Fotor",
]

# Original camera manufacturers (expected for unedited photos)
CAMERA_MANUFACTURERS = [
    "Apple",
    "Canon",
    "Nikon",
    "Sony",
    "Fujifilm",
    "Olympus",
    "Panasonic",
    "Samsung",
    "Google",
    "OnePlus",
    "Huawei",
    "Xiaomi",
    "DJI",  # Drones
]

# Social media platforms that re-encode images
SOCIAL_MEDIA_PLATFORMS = [
    "Instagram",
    "Facebook",
    "Twitter",
    "WhatsApp",
    "Snapchat",
    "TikTok",
]


# ─────────────────────────────────────────────────────────────────────────────
# Red Flag Definitions
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class RedFlag:
    """Represents a detected anomaly or tampering indicator."""
    severity: str               # "critical", "warning", "info"
    category: str               # Type of anomaly
    message: str                # Human-readable description
    score_impact: int           # Points added to tamper score
    technical_detail: str = ""  # Additional technical info


@dataclass
class AnalysisResult:
    """Complete forensic analysis result."""
    tamper_score: int                    # 0-100 probability of tampering
    risk_level: str                      # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    red_flags: list[RedFlag] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    recommendations: list[str] = field(default_factory=list)


# ─────────────────────────────────────────────────────────────────────────────
# Logic Engine Class
# ─────────────────────────────────────────────────────────────────────────────

class LogicEngine:
    """
    Forensic analysis engine that processes EXIF and hex data.
    
    Detects tampering indicators by analyzing metadata inconsistencies,
    software signatures, structural anomalies, and GPS data.
    """
    
    def __init__(self):
        """Initialize the logic engine."""
        self.exif_data: dict[str, Any] = {}
        self.hex_data: dict[str, Any] = {}
        self.red_flags: list[RedFlag] = []
        self.score: int = 0
    
    def analyze(
        self,
        exif_data: dict[str, Any],
        hex_data: dict[str, Any]
    ) -> AnalysisResult:
        """
        Perform comprehensive forensic analysis.
        
        Args:
            exif_data: Output from exif_parser.parse_exif()
            hex_data: Output from hex_analyzer.analyze_hex()
            
        Returns:
            AnalysisResult with tamper score and detected anomalies.
        """
        self.exif_data = exif_data
        self.hex_data = hex_data
        self.red_flags = []
        self.score = 0
        
        # Run all detection checks
        self._check_editing_software()
        self._check_make_vs_software()
        self._check_missing_gps()
        self._check_magic_bytes_mismatch()
        self._check_jpeg_structure()
        self._check_timestamp_anomalies()
        self._check_compression_quality()
        self._check_missing_exif()
        
        # Determine risk level
        risk_level = self._calculate_risk_level()
        
        # Generate recommendations
        recommendations = self._generate_recommendations()
        
        # Build summary
        summary = self._build_summary()
        
        return AnalysisResult(
            tamper_score=min(100, self.score),  # Cap at 100%
            risk_level=risk_level,
            red_flags=sorted(self.red_flags, key=lambda x: x.score_impact, reverse=True),
            summary=summary,
            recommendations=recommendations,
        )
    
    def _check_editing_software(self):
        """
        Detect image editing software in EXIF metadata.
        
        Presence of editing software indicates the image has been processed,
        which could mean manipulation.
        """
        software = self.exif_data.get("exif_data", {}).get("software")
        
        if not software:
            return
        
        # Check against known editing software
        for editing_tool in IMAGE_EDITING_SOFTWARE:
            if editing_tool.lower() in software.lower():
                self.red_flags.append(RedFlag(
                    severity="critical",
                    category="Software Signature",
                    message=f"Image processed with editing software: {editing_tool}",
                    score_impact=40,
                    technical_detail=f"EXIF Software tag: '{software}'",
                ))
                self.score += 40
                return
        
        # Check for social media platforms (re-encoding)
        for platform in SOCIAL_MEDIA_PLATFORMS:
            if platform.lower() in software.lower():
                self.red_flags.append(RedFlag(
                    severity="warning",
                    category="Software Signature",
                    message=f"Image re-encoded by social media platform: {platform}",
                    score_impact=15,
                    technical_detail=f"EXIF Software tag: '{software}'",
                ))
                self.score += 15
                return
    
    def _check_make_vs_software(self):
        """
        Detect inconsistencies between camera manufacturer and software.
        
        If the camera make suggests a specific device (e.g., iPhone) but
        software indicates editing tools, this is suspicious.
        """
        exif = self.exif_data.get("exif_data", {})
        make = exif.get("camera_make")
        model = exif.get("camera_model")
        software = exif.get("software")
        
        if not make or not software:
            return
        
        # Check if make is a camera manufacturer
        is_camera_make = any(
            manufacturer.lower() in make.lower()
            for manufacturer in CAMERA_MANUFACTURERS
        )
        
        if not is_camera_make:
            return
        
        # Check if software is editing software
        is_editing_software = any(
            editor.lower() in software.lower()
            for editor in IMAGE_EDITING_SOFTWARE
        )
        
        if is_editing_software:
            device_name = f"{make} {model}" if model else make
            self.red_flags.append(RedFlag(
                severity="critical",
                category="Metadata Mismatch",
                message=f"Device claims to be '{device_name}' but contains {software} signature",
                score_impact=35,
                technical_detail=f"Make: {make}, Software: {software}",
            ))
            self.score += 35
    
    def _check_missing_gps(self):
        """
        Detect if GPS coordinates have been stripped.
        
        Many cameras (especially smartphones) embed GPS data.
        Missing GPS could indicate deliberate metadata removal.
        """
        gps = self.exif_data.get("gps_data", {})
        exif = self.exif_data.get("exif_data", {})
        make = exif.get("camera_make") or ""
        
        # Check if this is a smartphone (likely to have GPS)
        is_smartphone = any(
            brand.lower() in make.lower()
            for brand in ["Apple", "Samsung", "Google", "Huawei", "Xiaomi", "OnePlus"]
        ) if make else False
        
        has_gps = gps.get("latitude") is not None and gps.get("longitude") is not None
        
        if is_smartphone and not has_gps:
            self.red_flags.append(RedFlag(
                severity="warning",
                category="Missing GPS Data",
                message=f"GPS coordinates stripped from smartphone image ({make})",
                score_impact=20,
                technical_detail="Expected GPS data from mobile device but none found",
            ))
            self.score += 20
    
    def _check_magic_bytes_mismatch(self):
        """
        Detect file extension mismatch with actual format.
        
        If the file extension doesn't match the magic bytes,
        the file may have been renamed to hide its true nature.
        """
        mismatch_data = self.hex_data.get("extension_mismatch", {})
        
        if mismatch_data.get("mismatch") and mismatch_data.get("is_suspicious"):
            self.red_flags.append(RedFlag(
                severity="critical",
                category="Format Mismatch",
                message=mismatch_data.get("message", "File extension doesn't match content"),
                score_impact=30,
                technical_detail=f"Expected: {mismatch_data.get('expected_format')}, "
                                f"Actual: {mismatch_data.get('actual_format')}",
            ))
            self.score += 30
    
    def _check_jpeg_structure(self):
        """
        Verify JPEG file structure integrity.
        
        Invalid or malformed JPEG structure can indicate:
        - Corruption
        - Manual hex editing
        - Steganography attempts
        """
        jpeg_analysis = self.hex_data.get("jpeg_analysis")
        
        if not jpeg_analysis:
            return
        
        if not jpeg_analysis.get("structure_valid"):
            missing = []
            if not jpeg_analysis.get("has_soi"):
                missing.append("SOI marker")
            if not jpeg_analysis.get("has_eoi"):
                missing.append("EOI marker")
            
            self.red_flags.append(RedFlag(
                severity="critical",
                category="Structure Integrity",
                message=f"Invalid JPEG structure: missing {', '.join(missing)}",
                score_impact=25,
                technical_detail="Critical JPEG markers absent or corrupted",
            ))
            self.score += 25
    
    def _check_timestamp_anomalies(self):
        """
        Detect suspicious timestamp patterns.
        
        Checks for:
        - Missing timestamps
        - Timestamps in the future
        - Unusual timestamp formats
        """
        exif = self.exif_data.get("exif_data", {})
        datetime_original = exif.get("datetime_original")
        datetime_digitized = exif.get("datetime_digitized")
        
        # Check for missing critical timestamps
        if not datetime_original and self.exif_data.get("has_exif"):
            self.red_flags.append(RedFlag(
                severity="warning",
                category="Timestamp Anomaly",
                message="Original capture timestamp is missing from EXIF",
                score_impact=10,
                technical_detail="DateTimeOriginal field not found",
            ))
            self.score += 10
        
        # Check for timestamp inconsistency (digitized before original)
        if datetime_original and datetime_digitized:
            try:
                # Simple string comparison works for YYYY:MM:DD HH:MM:SS format
                if datetime_digitized < datetime_original:
                    self.red_flags.append(RedFlag(
                        severity="warning",
                        category="Timestamp Anomaly",
                        message="Digitization date is earlier than capture date",
                        score_impact=15,
                        technical_detail=f"Original: {datetime_original}, "
                                        f"Digitized: {datetime_digitized}",
                    ))
                    self.score += 15
            except Exception:
                pass
    
    def _check_compression_quality(self):
        """
        Analyze JPEG compression quality for anomalies.
        
        Very low quality or unusual quantization tables can indicate:
        - Multiple re-compressions
        - Lossy editing
        - Quality degradation from social media
        """
        jpeg_analysis = self.hex_data.get("jpeg_analysis")
        
        if not jpeg_analysis:
            return
        
        quality = jpeg_analysis.get("estimated_quality")
        
        if quality is None:
            return
        
        # Very low quality is suspicious (heavy compression or re-saves)
        if quality < 50:
            self.red_flags.append(RedFlag(
                severity="warning",
                category="Compression Quality",
                message=f"Very low JPEG quality detected ({quality:.1f}%)",
                score_impact=12,
                technical_detail="Multiple compressions or heavy editing suspected",
            ))
            self.score += 12
        
        # Check for multiple DQT tables (unusual in standard photos)
        dqt_count = jpeg_analysis.get("dqt_count", 0)
        if dqt_count > 2:
            self.red_flags.append(RedFlag(
                severity="info",
                category="Compression Quality",
                message=f"Unusual number of quantization tables ({dqt_count})",
                score_impact=5,
                technical_detail="May indicate non-standard compression",
            ))
            self.score += 5
    
    def _check_missing_exif(self):
        """
        Detect completely missing EXIF data.
        
        Modern cameras and smartphones always embed EXIF.
        Missing EXIF is highly suspicious.
        """
        has_exif = self.exif_data.get("has_exif", False)
        file_format = self.hex_data.get("magic_bytes", {}).get("detected_format")
        
        # JPEG and some other formats should have EXIF
        if file_format == "JPEG" and not has_exif:
            self.red_flags.append(RedFlag(
                severity="critical",
                category="Missing EXIF",
                message="JPEG file contains no EXIF metadata",
                score_impact=35,
                technical_detail="All metadata has been stripped or image is synthetic",
            ))
            self.score += 35
    
    def _calculate_risk_level(self) -> str:
        """
        Determine overall risk level based on tamper score.
        
        Returns:
            Risk level string: "LOW", "MEDIUM", "HIGH", or "CRITICAL"
        """
        if self.score >= 80:
            return "CRITICAL"
        elif self.score >= 50:
            return "HIGH"
        elif self.score >= 25:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _generate_recommendations(self) -> list[str]:
        """
        Generate actionable recommendations based on findings.
        
        Returns:
            List of recommendation strings.
        """
        recommendations = []
        
        if self.score >= 70:
            recommendations.append(
                "This image shows strong indicators of manipulation. "
                "Request the original unedited file from the source."
            )
        
        if any(flag.category == "Software Signature" for flag in self.red_flags):
            recommendations.append(
                "Verify the authenticity with the alleged source device or photographer."
            )
        
        if any(flag.category == "Missing GPS Data" for flag in self.red_flags):
            recommendations.append(
                "GPS data has been removed. Check if location information is critical for your investigation."
            )
        
        if any(flag.category == "Format Mismatch" for flag in self.red_flags):
            recommendations.append(
                "File extension does not match content. Examine the file with a hex editor for hidden data."
            )
        
        if not self.exif_data.get("has_exif"):
            recommendations.append(
                "No EXIF data present. Investigate the source and creation method of this file."
            )
        
        if self.score < 25:
            recommendations.append(
                "No major tampering indicators detected. Image appears to be authentic, "
                "but always verify with additional evidence."
            )
        
        return recommendations
    
    def _build_summary(self) -> dict[str, Any]:
        """Build a summary of key findings."""
        exif = self.exif_data.get("exif_data", {})
        hex_info = self.hex_data.get("magic_bytes", {})
        
        return {
            "total_red_flags": len(self.red_flags),
            "critical_flags": sum(1 for f in self.red_flags if f.severity == "critical"),
            "warning_flags": sum(1 for f in self.red_flags if f.severity == "warning"),
            "has_exif": self.exif_data.get("has_exif", False),
            "detected_format": hex_info.get("detected_format", "Unknown"),
            "camera_info": f"{exif.get('camera_make', 'Unknown')} {exif.get('camera_model', '')}".strip(),
            "software": exif.get("software", "Not specified"),
        }


# ─────────────────────────────────────────────────────────────────────────────
# Convenience Function
# ─────────────────────────────────────────────────────────────────────────────

def analyze_image(exif_data: dict[str, Any], hex_data: dict[str, Any]) -> AnalysisResult:
    """
    Convenience function to perform forensic analysis.
    
    Args:
        exif_data: Output from parse_exif()
        hex_data: Output from analyze_hex()
        
    Returns:
        AnalysisResult with tamper score and findings.
        
    Example:
        >>> from src.exif_parser import parse_exif
        >>> from src.hex_analyzer import analyze_hex
        >>> from src.logic_engine import analyze_image
        >>> 
        >>> exif = parse_exif("photo.jpg")
        >>> hex_data = analyze_hex("photo.jpg")
        >>> result = analyze_image(exif, hex_data)
        >>> 
        >>> print(f"Tamper Score: {result.tamper_score}%")
        >>> print(f"Risk Level: {result.risk_level}")
        >>> for flag in result.red_flags:
        >>>     print(f"- {flag.message}")
    """
    engine = LogicEngine()
    return engine.analyze(exif_data, hex_data)


# ─────────────────────────────────────────────────────────────────────────────
# Module Test
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    import json
    from pathlib import Path
    
    # Import sibling modules
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from src.exif_parser import parse_exif
    from src.hex_analyzer import analyze_hex
    
    if len(sys.argv) < 2:
        print("Usage: python logic_engine.py <image_path>")
        sys.exit(1)
    
    image_path = sys.argv[1]
    
    try:
        print("🔍 Analyzing image...\n")
        
        # Parse data
        exif_data = parse_exif(image_path)
        hex_data = analyze_hex(image_path)
        
        # Run analysis
        result = analyze_image(exif_data, hex_data)
        
        # Display results
        print(f"{'='*60}")
        print(f"TAMPER PROBABILITY SCORE: {result.tamper_score}%")
        print(f"RISK LEVEL: {result.risk_level}")
        print(f"{'='*60}\n")
        
        print(f"📊 Summary:")
        for key, value in result.summary.items():
            print(f"  {key}: {value}")
        
        print(f"\n🚩 Red Flags ({len(result.red_flags)}):")
        for flag in result.red_flags:
            severity_icon = {
                "critical": "🔴",
                "warning": "🟡",
                "info": "🔵",
            }.get(flag.severity, "⚪")
            
            print(f"\n  {severity_icon} [{flag.severity.upper()}] {flag.category}")
            print(f"     {flag.message}")
            print(f"     Impact: +{flag.score_impact}%")
            if flag.technical_detail:
                print(f"     Details: {flag.technical_detail}")
        
        print(f"\n💡 Recommendations:")
        for i, rec in enumerate(result.recommendations, 1):
            print(f"  {i}. {rec}")
        
    except FileNotFoundError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
