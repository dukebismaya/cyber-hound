# 🛡️ CyberHound v2.0 - Professional Digital Forensics

<div align="center">

![CyberHound Banner](https://img.shields.io/badge/CyberHound-v2.0-00d4ff?style=for-the-badge&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PHBhdGggZmlsbD0iI2ZmZiIgZD0iTTEyIDJDNi40OCAyIDIgNi40OCAyIDEyczQuNDggMTAgMTAgMTAgMTAtNC40OCAxMC0xMFMxNy41MiAyIDEyIDJ6Ii8+PC9zdmc+)
![Python](https://img.shields.io/badge/Python-3.9+-3776ab?style=for-the-badge&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.30+-ff4b4b?style=for-the-badge&logo=streamlit&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-00ff88?style=for-the-badge)

**Advanced Media Tampering Detection & Metadata Forensics**

*Detect manipulation, verify authenticity, and analyze media files with cutting-edge forensic techniques.*

</div>

---

## ✨ Features

### 🔍 Core Analysis
| Feature | Description |
|---------|-------------|
| **EXIF Extraction** | Deep metadata extraction with GPS coordinate conversion |
| **Binary Analysis** | Magic byte verification, JPEG marker parsing, structure validation |
| **Tampering Detection** | AI-powered scoring system detecting manipulation indicators |
| **Hash Generation** | MD5, SHA-1, SHA-256, SHA-512 for evidence integrity |

### 🧪 Advanced Detection
| Feature | Description |
|---------|-------------|
| **Error Level Analysis (ELA)** | Visual detection of edited regions |
| **AI Image Detection** | Identify DALL-E, Midjourney, Stable Diffusion outputs |
| **Thumbnail Forensics** | Compare embedded thumbnails to detect mismatches |
| **Noise Analysis** | Detect inconsistent noise patterns from splicing |

### 📊 Professional Output
| Feature | Description |
|---------|-------------|
| **PDF Reports** | Generate court-ready forensic documentation |
| **JSON Export** | Machine-readable analysis data |
| **Risk Scoring** | 0-100% tamper probability with risk levels |
| **Visual Dashboard** | Cyber-aesthetic UI with real-time analysis |

---

## 🚀 Quick Start

### Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/cyber-hound.git
cd cyber-hound

# Create virtual environment (recommended)
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Run the Application

```bash
streamlit run app.py
```

The application will open in your default browser at `http://localhost:8501`

---

## 📖 Usage Guide

### Basic Analysis
1. **Upload** an image file (JPG, PNG, GIF, BMP, WebP, TIFF)
2. **Review** the threat assessment dashboard
3. **Examine** detected anomalies and red flags
4. **Explore** detailed analysis tabs

### Analysis Options
- **ELA Analysis**: Detect edited regions through compression artifacts
- **AI Detection**: Check for AI-generated image signatures
- **Thumbnail Check**: Compare embedded thumbnails for mismatches
- **Noise Analysis**: Detect splicing through noise pattern inconsistencies

### Export Options
- **JSON**: Machine-readable format for integration
- **PDF**: Professional forensic report for documentation

---

## 🔬 Detection Capabilities

### Red Flag Categories

| Category | Impact | Description |
|----------|--------|-------------|
| **Software Signature** | +40% | Editing software detected in EXIF |
| **Metadata Mismatch** | +35% | Camera make doesn't match software |
| **Missing EXIF** | +35% | No metadata in JPEG file |
| **Format Mismatch** | +30% | Extension doesn't match magic bytes |
| **Structure Invalid** | +25% | Missing critical JPEG markers |
| **Missing GPS** | +20% | GPS stripped from smartphone image |
| **Low Quality** | +12% | Heavy compression detected |
| **Timestamp Anomaly** | +10% | Missing or inconsistent timestamps |

### Risk Levels

| Level | Score Range | Interpretation |
|-------|-------------|----------------|
| 🟢 **LOW** | 0-24% | Image appears authentic |
| 🟡 **MEDIUM** | 25-49% | Some indicators present |
| 🟠 **HIGH** | 50-79% | Strong manipulation indicators |
| 🔴 **CRITICAL** | 80-100% | Highly likely manipulated |

---

## 🛠️ Technical Architecture

```
cyber-hound/
├── app.py                    # Main Streamlit application
├── requirements.txt          # Python dependencies
├── README.md                 # Documentation
└── src/
    ├── __init__.py
    ├── exif_parser.py        # EXIF metadata extraction
    ├── hex_analyzer.py       # Binary structure analysis
    ├── logic_engine.py       # Tampering detection logic
    ├── utils.py              # Hash generation & utilities
    ├── ela_analyzer.py       # Error Level Analysis
    ├── thumbnail_forensics.py # Thumbnail comparison
    ├── ai_detector.py        # AI-generated detection
    └── report_generator.py   # PDF/JSON export
```

---

## 🔐 Security & Privacy

- **Offline Operation**: All analysis performed locally
- **No Data Transmission**: Files never leave your system
- **Secure Hashing**: Industry-standard cryptographic algorithms
- **Evidence Integrity**: Hash verification for chain of custody

---

## 📋 Requirements

- Python 3.9 or higher
- Modern web browser (Chrome, Firefox, Safari, Edge)
- Minimum 4GB RAM recommended

### Dependencies

```
streamlit>=1.30.0
Pillow>=10.0.0
exifread>=3.0.0
numpy>=1.24.0
scipy>=1.11.0
reportlab>=4.0.0  # For PDF export
```

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit issues and pull requests.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## ⚠️ Disclaimer

CyberHound is designed for **legitimate forensic investigation purposes only**. Users are responsible for ensuring their use complies with applicable laws and regulations. This tool should be used ethically and with proper authorization.

---

## 📜 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

<div align="center">

**🛡️ CyberHound v2.0** | Professional Digital Forensics

*Built for investigators, by investigators.*

</div>
