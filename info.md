# 🛡️ CyberHound - Technical Information & Documentation

<div align="center">

**Professional Digital Forensics & Media Tampering Detection Platform**

*Version 2.0 | Built by Bismaya & Team*

---

</div>

## 📋 Table of Contents

1. [Overview](#overview)
2. [Purpose & Use Cases](#purpose--use-cases)
3. [How It Works](#how-it-works)
4. [Technical Architecture](#technical-architecture)
5. [Core Analysis Modules](#core-analysis-modules)
6. [Detection Methodology](#detection-methodology)
7. [Risk Scoring System](#risk-scoring-system)
8. [File Support](#file-support)
9. [Security & Privacy](#security--privacy)
10. [API Reference](#api-reference)
11. [Frequently Asked Questions](#frequently-asked-questions)

---

## Overview

**CyberHound** is a professional-grade digital forensics platform designed to detect image manipulation, verify media authenticity, and extract comprehensive metadata from digital images. Built with a cyberpunk-inspired interface, it combines multiple forensic analysis techniques into a unified, easy-to-use tool.

### Key Highlights

| Aspect | Description |
|--------|-------------|
| **Primary Function** | Digital image forensics and tampering detection |
| **Target Users** | Forensic investigators, journalists, security researchers, legal professionals |
| **Operation Mode** | 100% offline - no data ever leaves your system |
| **Analysis Time** | Typically 2-10 seconds per image |
| **Output Formats** | Interactive dashboard, JSON, PDF reports |

---

## Purpose & Use Cases

### Who Is CyberHound For?

CyberHound serves professionals who need to verify the authenticity and integrity of digital images:

#### 🔍 **Digital Forensic Investigators**
- Analyze evidence in criminal investigations
- Verify authenticity of submitted digital images
- Generate court-admissible forensic reports
- Maintain chain of custody documentation

#### 📰 **Journalists & Fact-Checkers**
- Verify user-submitted photographs
- Detect manipulated images in news stories
- Identify AI-generated synthetic images
- Validate source authenticity

#### ⚖️ **Legal Professionals**
- Examine evidence for litigation
- Verify document and image authenticity
- Prepare forensic analysis reports for court
- Detect tampering in insurance claims

#### 🛡️ **Security Researchers**
- Study image manipulation techniques
- Research AI-generated content detection
- Analyze deepfake and synthetic media
- Develop counter-forensics understanding

#### 🏢 **Corporate Security Teams**
- Verify employee-submitted documents
- Detect fraudulent images in HR processes
- Analyze potential phishing assets
- Investigate internal misconduct claims

---

## How It Works

CyberHound employs a multi-layered analysis approach that examines images at multiple levels:

### Analysis Pipeline

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         IMAGE UPLOAD                                    │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    STAGE 1: METADATA EXTRACTION                         │
│  • EXIF data parsing                                                    │
│  • GPS coordinate conversion                                            │
│  • Camera/device identification                                         │
│  • Timestamp analysis                                                   │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    STAGE 2: BINARY ANALYSIS                             │
│  • Magic byte verification                                              │
│  • JPEG marker structure validation                                     │
│  • File format integrity check                                          │
│  • Embedded data detection                                              │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    STAGE 3: VISUAL FORENSICS                            │
│  • Error Level Analysis (ELA)                                           │
│  • Thumbnail comparison                                                 │
│  • Noise pattern analysis                                               │
│  • Compression artifact detection                                       │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    STAGE 4: AI DETECTION                                │
│  • DALL-E signature detection                                           │
│  • Midjourney pattern recognition                                       │
│  • Stable Diffusion artifact analysis                                   │
│  • GAN fingerprint detection                                            │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    STAGE 5: RISK ASSESSMENT                             │
│  • Red flag aggregation                                                 │
│  • Weighted scoring algorithm                                           │
│  • Confidence calculation                                               │
│  • Final verdict determination                                          │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         RESULTS & EXPORT                                │
│  • Interactive dashboard                                                │
│  • JSON data export                                                     │
│  • Professional PDF report                                              │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Technical Architecture

### Project Structure

```
cyber-hound/
├── app.py                      # Main Streamlit application
├── requirements.txt            # Python dependencies
├── README.md                   # Project overview
├── info.md                     # This documentation file
└── src/
    ├── __init__.py             # Package initialization
    ├── exif_parser.py          # EXIF metadata extraction
    ├── hex_analyzer.py         # Binary structure analysis
    ├── logic_engine.py         # Tampering detection logic
    ├── utils.py                # Hash generation & utilities
    ├── ela_analyzer.py         # Error Level Analysis
    ├── thumbnail_forensics.py  # Thumbnail comparison
    ├── ai_detector.py          # AI-generated detection
    └── report_generator.py     # PDF/JSON export
```

### Technology Stack

| Component | Technology | Purpose |
|-----------|------------|---------|
| **Frontend** | Streamlit | Interactive web interface |
| **Image Processing** | Pillow (PIL) | Image manipulation and analysis |
| **EXIF Parsing** | exifread | Metadata extraction |
| **Numerical Analysis** | NumPy, SciPy | Statistical computations |
| **PDF Generation** | ReportLab | Professional report output |
| **Hashing** | hashlib | Cryptographic integrity verification |

### Data Flow

1. **Input**: User uploads image file via drag-and-drop or file picker
2. **Validation**: File format and integrity verification
3. **Processing**: Parallel analysis across all modules
4. **Aggregation**: Results combined into unified assessment
5. **Output**: Interactive dashboard + exportable reports

---

## Core Analysis Modules

### 1. EXIF Parser (`exif_parser.py`)

Extracts and interprets embedded metadata from images.

**Capabilities:**
- Camera make, model, and serial number extraction
- GPS coordinate parsing with decimal conversion
- Date/time stamp analysis with timezone handling
- Software and editing history detection
- Lens and exposure information
- Copyright and author metadata

**Key Detections:**
- Editing software signatures (Photoshop, GIMP, etc.)
- Metadata stripping indicators
- Timestamp inconsistencies
- Device-to-software mismatches

### 2. Hex Analyzer (`hex_analyzer.py`)

Performs deep binary-level inspection of image files.

**Capabilities:**
- Magic byte verification (file signature)
- JPEG marker structure parsing (SOI, APP0, APP1, SOF, DHT, DQT, SOS, EOI)
- Embedded thumbnail detection
- Hidden data scanning
- File structure integrity validation

**Key Detections:**
- File extension mismatches
- Missing or corrupted markers
- Steganographic indicators
- Truncated or appended data

### 3. Logic Engine (`logic_engine.py`)

Central intelligence that processes all inputs and calculates risk scores.

**Capabilities:**
- Multi-factor red flag analysis
- Weighted scoring algorithm
- Context-aware assessment
- Confidence level calculation

**Risk Factors Analyzed:**
| Factor | Weight | Description |
|--------|--------|-------------|
| Software Detection | +40% | Editing software in EXIF |
| Make/Software Mismatch | +35% | Camera brand doesn't match editor |
| Missing EXIF (JPEG) | +35% | No metadata in JPEG file |
| Format Mismatch | +30% | Extension vs magic bytes conflict |
| Structure Invalid | +25% | Missing critical file markers |
| Missing GPS | +20% | GPS stripped from smartphone |
| Low Quality | +12% | Heavy compression detected |
| Timestamp Anomaly | +10% | Missing or suspicious timestamps |

### 4. ELA Analyzer (`ela_analyzer.py`)

Error Level Analysis for detecting edited regions.

**How ELA Works:**
1. Re-saves image at known quality level (e.g., 95%)
2. Compares original to re-saved version
3. Highlights regions with different compression levels
4. Edited areas appear brighter due to compression mismatches

**Use Cases:**
- Detecting composited/spliced images
- Finding retouched or cloned regions
- Identifying locally-modified areas

### 5. Thumbnail Forensics (`thumbnail_forensics.py`)

Compares embedded thumbnails against the main image.

**How It Works:**
1. Extracts embedded EXIF thumbnail (if present)
2. Generates comparison thumbnail from main image
3. Performs perceptual hashing (pHash) comparison
4. Calculates structural similarity index (SSIM)

**What Mismatches Indicate:**
- Image was cropped after initial capture
- Original was significantly edited
- Thumbnail from different source image

### 6. AI Detector (`ai_detector.py`)

Identifies AI-generated synthetic images.

**Detection Methods:**
- **DALL-E**: Watermark detection, characteristic color patterns
- **Midjourney**: Style signatures, upscaling artifacts
- **Stable Diffusion**: Texture patterns, hand/face anomalies
- **GAN Fingerprints**: Spectral analysis for generator signatures

**Indicators Analyzed:**
- Unnatural texture smoothness
- Facial feature inconsistencies
- Text/symbol rendering errors
- Lighting and shadow anomalies
- Repetitive pattern artifacts

### 7. Report Generator (`report_generator.py`)

Creates professional documentation for findings.

**JSON Export:**
- Complete structured data
- Machine-readable format
- Suitable for automated processing
- All raw analysis results included

**PDF Report:**
- Professional layout with branding
- Executive summary
- Detailed findings per category
- Visual evidence presentation
- Chain of custody metadata
- Digital signatures (optional)

---

## Detection Methodology

### Red Flag System

CyberHound uses a weighted red flag system where each detected anomaly contributes to the overall tampering score.

```
Final Score = Σ (Flag Weight × Confidence Factor)
```

### Red Flag Categories

| Category | Base Weight | Confidence Range | Description |
|----------|-------------|------------------|-------------|
| `SOFTWARE_SIGNATURE` | 40% | 0.8-1.0 | Editing software detected |
| `MAKE_SOFTWARE_MISMATCH` | 35% | 0.9-1.0 | Brand inconsistency |
| `MISSING_EXIF` | 35% | 0.7-1.0 | Stripped metadata |
| `FORMAT_MISMATCH` | 30% | 1.0 | Extension/magic conflict |
| `STRUCTURE_INVALID` | 25% | 0.9-1.0 | Missing file markers |
| `GPS_STRIPPED` | 20% | 0.5-0.8 | Location data removed |
| `LOW_QUALITY` | 12% | 0.6-0.9 | Heavy compression |
| `TIMESTAMP_ANOMALY` | 10% | 0.5-0.8 | Time inconsistencies |

### Confidence Factors

Each detection includes a confidence level based on:
- Detection certainty (is the indicator definitely present?)
- False positive likelihood (could this occur naturally?)
- Corroborating evidence (do other flags support this?)

---

## Risk Scoring System

### Risk Levels

| Level | Score Range | Visual | Interpretation |
|-------|-------------|--------|----------------|
| **LOW** | 0-24% | 🟢 | Image appears authentic with no significant tampering indicators |
| **MEDIUM** | 25-49% | 🟡 | Some indicators present; warrants closer inspection |
| **HIGH** | 50-79% | 🟠 | Strong manipulation indicators; likely edited |
| **CRITICAL** | 80-100% | 🔴 | Overwhelming evidence of manipulation |

### Score Calculation Example

```
Example: Edited smartphone photo

Detected Flags:
+ SOFTWARE_SIGNATURE (Photoshop detected)     = 40%
+ MAKE_SOFTWARE_MISMATCH (Apple + Adobe)      = 35%
+ GPS_STRIPPED (location removed)             = 20%
                                              ─────
                                      Score  = 95%
                                      Level  = CRITICAL 🔴
```

---

## File Support

### Supported Formats

| Format | Extension | Read | Full Analysis | Notes |
|--------|-----------|------|---------------|-------|
| JPEG/JPG | `.jpg`, `.jpeg` | ✅ | ✅ | Full EXIF, ELA, structure |
| PNG | `.png` | ✅ | ⚠️ | Limited EXIF support |
| GIF | `.gif` | ✅ | ⚠️ | Basic analysis only |
| BMP | `.bmp` | ✅ | ⚠️ | No EXIF, structure only |
| WebP | `.webp` | ✅ | ⚠️ | Limited metadata |
| TIFF | `.tif`, `.tiff` | ✅ | ✅ | Full EXIF support |
| HEIC | `.heic` | ⚠️ | ⚠️ | Requires additional codec |

### File Size Limits

| Limit | Value | Reason |
|-------|-------|--------|
| Maximum Size | 200 MB | Memory constraints |
| Recommended | < 50 MB | Optimal performance |
| Minimum | 1 KB | Valid image threshold |

---

## Security & Privacy

### Privacy Guarantees

CyberHound is designed with privacy as a core principle:

| Guarantee | Description |
|-----------|-------------|
| **100% Offline** | All processing happens locally on your machine |
| **No Upload** | Files never leave your system |
| **No Telemetry** | No usage data collected or transmitted |
| **No Internet Required** | Works completely disconnected |
| **Memory Only** | Temporary files cleaned after analysis |

### Security Features

| Feature | Implementation |
|---------|----------------|
| **Hash Integrity** | SHA-256 verification for chain of custody |
| **Report Signing** | Optional cryptographic signatures |
| **Secure Cleanup** | Temporary files securely deleted |
| **Input Validation** | Strict file type verification |

### Chain of Custody

For legal proceedings, CyberHound provides:
- Original file hash (MD5, SHA-1, SHA-256, SHA-512)
- Analysis timestamp with timezone
- Software version used
- Complete finding documentation
- Reproducible analysis results

---

## API Reference

### Core Functions

#### EXIF Parser
```python
from src.exif_parser import parse_exif

result = parse_exif(image_path)
# Returns: dict with metadata, gps_info, timestamps, software
```

#### Hex Analyzer
```python
from src.hex_analyzer import analyze_binary

result = analyze_binary(image_path)
# Returns: dict with magic_bytes, markers, structure_valid
```

#### Logic Engine
```python
from src.logic_engine import analyze_tampering

result = analyze_tampering(exif_data, hex_data, filename)
# Returns: dict with score, risk_level, red_flags, verdict
```

#### ELA Analysis
```python
from src.ela_analyzer import perform_ela

result = perform_ela(image_path, quality=95)
# Returns: dict with ela_image, variance, hotspots
```

#### AI Detection
```python
from src.ai_detector import detect_ai_generated

result = detect_ai_generated(image_path)
# Returns: dict with is_ai, confidence, detected_source
```

#### Report Generation
```python
from src.report_generator import ForensicPDFReport

report = ForensicPDFReport(analysis_results)
pdf_bytes = report.generate()
```

---

## Frequently Asked Questions

### General Questions

**Q: Is CyberHound free to use?**
A: Yes, CyberHound is open-source and free for personal and professional use under the MIT license.

**Q: Does CyberHound work offline?**
A: Yes, 100% offline. No internet connection is required, and no data is ever transmitted.

**Q: Can I use CyberHound results in court?**
A: CyberHound provides forensic-grade analysis with chain of custody documentation. However, admissibility depends on jurisdiction and case specifics. Consult with legal counsel.

### Technical Questions

**Q: Why does a genuine photo show as "Medium Risk"?**
A: Some legitimate processing (resizing, format conversion, social media upload) can trigger indicators. Context matters - review individual red flags.

**Q: Can CyberHound detect all manipulations?**
A: No forensic tool is 100% accurate. CyberHound detects common manipulation patterns but sophisticated edits may evade detection.

**Q: How accurate is the AI detection?**
A: AI detection is a rapidly evolving field. CyberHound's detection works best on images from major generators (DALL-E, Midjourney, Stable Diffusion) but may miss newer or fine-tuned models.

**Q: Why doesn't ELA show anything on some edited images?**
A: ELA is most effective when edits were made after initial compression. Images edited before first save, or with uniform recompression, may not show clear ELA artifacts.

### Troubleshooting

**Q: The app is slow with large images**
A: Try resizing images before analysis, or ensure you have adequate RAM (4GB+ recommended).

**Q: PDF export isn't working**
A: Ensure ReportLab is installed: `pip install reportlab`

**Q: Some EXIF fields show as empty**
A: Not all devices embed all metadata fields. Empty fields may indicate stripped data or device limitations.

---

## Version History

| Version | Date | Highlights |
|---------|------|------------|
| **2.0** | April 2026 | Complete rewrite with cyber UI, AI detection, enhanced ELA |
| **1.5** | January 2026 | Added thumbnail forensics, PDF reports |
| **1.0** | October 2025 | Initial release with EXIF and hex analysis |

---

## Support & Contact

- **GitHub Issues**: Report bugs and feature requests
- **Documentation**: This file and README.md
- **License**: MIT License

---

<div align="center">

**🛡️ CyberHound v2.0**

*Professional Digital Forensics Tool*

*Built for investigators, by investigators.*

© 2026 Bismaya Labs | All Rights Reserved

</div>
