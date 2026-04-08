"""
CyberHound v2.0 - Professional Digital Forensics Tool
Advanced media tampering detection with cyber-aesthetic UI.
"""

import streamlit as st
import tempfile
import os
import base64
import io
from pathlib import Path
from datetime import datetime

# Import backend modules conditionally
# We delay heavy imports to speed up the app initial loading time.
from src.utils import format_file_size

# Optional imports
import importlib.util
HAS_REPORTLAB = importlib.util.find_spec("reportlab") is not None


# ─────────────────────────────────────────────────────────────────────────────
# Page Configuration
# ─────────────────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="CyberHound v2.0 | Digital Forensics",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────────────────────────────────────
# Cyber Aesthetic CSS
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    /* Import cyber fonts */
    @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;500;600;700;800;900&family=Share+Tech+Mono&family=Rajdhani:wght@300;400;500;600;700&display=swap');
    
    /* Root variables */
    :root {
        --cyber-cyan: #00d4ff;
        --cyber-magenta: #ff00ff;
        --cyber-green: #00ff88;
        --cyber-red: #ff0040;
        --cyber-orange: #ff6b35;
        --cyber-yellow: #ffc107;
        --cyber-dark: #0a0e14;
        --cyber-darker: #050709;
        --cyber-card: #0d1117;
        --cyber-border: #1e2530;
        --cyber-text: #c9d1d9;
        --cyber-muted: #8b949e;
        --glow-cyan: 0 0 20px rgba(0, 212, 255, 0.5);
        --glow-magenta: 0 0 20px rgba(255, 0, 255, 0.5);
        --glow-green: 0 0 20px rgba(0, 255, 136, 0.5);
        --glow-red: 0 0 20px rgba(255, 0, 64, 0.5);
    }
    
    /* Main app background - Hacker Theme */
    .stApp {
        background-color: #020502 !important;
        background-image: radial-gradient(circle at center, #051005 0%, #000000 100%) !important;
        background-attachment: fixed;
    }
    
    /* Animated hacker grid background */
    .stApp::before {
        content: "";
        position: fixed;
        top: 0;
        left: 0;
        width: 100%;
        height: 100%;
        background-image: 
            linear-gradient(rgba(0, 255, 136, 0.04) 1px, transparent 1px),
            linear-gradient(90deg, rgba(0, 255, 136, 0.04) 1px, transparent 1px);
        background-size: 40px 40px;
        pointer-events: none;
        z-index: -1;
    }
    
    /* Scanline effect */
    .stApp::after {
        content: "";
        position: fixed;
        top: 0;
        left: 0;
        width: 100%;
        height: 100%;
        background: repeating-linear-gradient(
            0deg,
            rgba(0, 255, 136, 0.02),
            rgba(0, 255, 136, 0.02) 1px,
            transparent 1px,
            transparent 3px
        );
        pointer-events: none;
        z-index: 9999;
        opacity: 0.8;
    }
    
    /* Main header styling */
    .cyber-header {
        font-family: 'Orbitron', sans-serif;
        font-size: 3rem;
        font-weight: 900;
        text-align: center;
        background: linear-gradient(90deg, #00d4ff, #ff00ff, #00d4ff);
        background-size: 200% auto;
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        animation: gradient-shift 3s ease infinite;
        margin-bottom: 0.5rem;
        letter-spacing: 4px;
    }
    
    @keyframes gradient-shift {
        0%, 100% { background-position: 0% center; }
        50% { background-position: 100% center; }
    }
    
    .cyber-subtitle {
        font-family: 'Share Tech Mono', monospace;
        color: var(--cyber-muted);
        text-align: center;
        font-size: 1rem;
        letter-spacing: 3px;
        margin-bottom: 2rem;
    }
    
    /* Glowing border effect */
    .glow-border {
        border: 1px solid var(--cyber-cyan);
        box-shadow: var(--glow-cyan), inset 0 0 20px rgba(0, 212, 255, 0.1);
        border-radius: 10px;
    }
    
    /* Section titles */
    .section-title {
        font-family: 'Orbitron', sans-serif;
        color: var(--cyber-cyan);
        font-size: 1.2rem;
        font-weight: 600;
        margin: 2rem 0 1rem 0;
        padding-bottom: 0.5rem;
        border-bottom: 2px solid var(--cyber-cyan);
        text-transform: uppercase;
        letter-spacing: 2px;
        text-shadow: 0 0 10px rgba(0, 212, 255, 0.5);
    }
    
    /* Metric cards */
    .metric-card {
        background: linear-gradient(135deg, rgba(13, 17, 23, 0.9) 0%, rgba(10, 14, 20, 0.9) 100%);
        border: 1px solid var(--cyber-border);
        border-radius: 12px;
        padding: 1.5rem;
        text-align: center;
        backdrop-filter: blur(10px);
        transition: all 0.3s ease;
    }
    
    .metric-card:hover {
        border-color: var(--cyber-cyan);
        box-shadow: var(--glow-cyan);
        transform: translateY(-2px);
    }
    
    /* Risk level badges */
    .risk-critical {
        background: linear-gradient(90deg, #ff0040, #ff2d60);
        color: white;
        padding: 8px 16px;
        border-radius: 20px;
        font-family: 'Orbitron', sans-serif;
        font-weight: 700;
        text-transform: uppercase;
        animation: pulse-red 2s infinite;
        box-shadow: 0 0 20px rgba(255, 0, 64, 0.5);
    }
    
    .risk-high {
        background: linear-gradient(90deg, #ff6b35, #ff8855);
        color: white;
        padding: 8px 16px;
        border-radius: 20px;
        font-family: 'Orbitron', sans-serif;
        font-weight: 700;
        text-transform: uppercase;
        box-shadow: 0 0 15px rgba(255, 107, 53, 0.5);
    }
    
    .risk-medium {
        background: linear-gradient(90deg, #ffc107, #ffd54f);
        color: black;
        padding: 8px 16px;
        border-radius: 20px;
        font-family: 'Orbitron', sans-serif;
        font-weight: 700;
        text-transform: uppercase;
    }
    
    .risk-low {
        background: linear-gradient(90deg, #00ff88, #50ffaa);
        color: black;
        padding: 8px 16px;
        border-radius: 20px;
        font-family: 'Orbitron', sans-serif;
        font-weight: 700;
        text-transform: uppercase;
        box-shadow: 0 0 15px rgba(0, 255, 136, 0.5);
    }
    
    @keyframes pulse-red {
        0%, 100% { box-shadow: 0 0 20px rgba(255, 0, 64, 0.5); }
        50% { box-shadow: 0 0 40px rgba(255, 0, 64, 0.8); }
    }
    
    /* Score display */
    .score-display {
        font-family: 'Orbitron', sans-serif;
        font-size: 4rem;
        font-weight: 900;
        text-align: center;
        line-height: 1;
    }
    
    .score-critical { color: #ff0040; text-shadow: 0 0 30px rgba(255, 0, 64, 0.7); }
    .score-high { color: #ff6b35; text-shadow: 0 0 30px rgba(255, 107, 53, 0.7); }
    .score-medium { color: #ffc107; text-shadow: 0 0 30px rgba(255, 193, 7, 0.7); }
    .score-low { color: #00ff88; text-shadow: 0 0 30px rgba(0, 255, 136, 0.7); }
    
    /* Terminal style text */
    .terminal-text {
        font-family: 'Share Tech Mono', monospace;
        background: rgba(0, 0, 0, 0.5);
        border: 1px solid var(--cyber-border);
        border-radius: 8px;
        padding: 1rem;
        color: var(--cyber-green);
        font-size: 0.85rem;
        overflow-x: auto;
        white-space: pre;
    }
    
    /* Flag cards */
    .flag-critical {
        background: linear-gradient(135deg, rgba(255, 0, 64, 0.15) 0%, rgba(255, 0, 64, 0.05) 100%);
        border-left: 4px solid #ff0040;
        padding: 1rem;
        margin: 0.5rem 0;
        border-radius: 0 8px 8px 0;
    }
    
    .flag-warning {
        background: linear-gradient(135deg, rgba(255, 193, 7, 0.15) 0%, rgba(255, 193, 7, 0.05) 100%);
        border-left: 4px solid #ffc107;
        padding: 1rem;
        margin: 0.5rem 0;
        border-radius: 0 8px 8px 0;
    }
    
    .flag-info {
        background: linear-gradient(135deg, rgba(0, 212, 255, 0.15) 0%, rgba(0, 212, 255, 0.05) 100%);
        border-left: 4px solid #00d4ff;
        padding: 1rem;
        margin: 0.5rem 0;
        border-radius: 0 8px 8px 0;
    }
    
    /* Tabs styling */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        background: transparent;
    }
    
    .stTabs [data-baseweb="tab"] {
        font-family: 'Rajdhani', sans-serif;
        font-weight: 600;
        color: var(--cyber-muted);
        background: rgba(13, 17, 23, 0.8);
        border: 1px solid var(--cyber-border);
        border-radius: 8px 8px 0 0;
        padding: 10px 20px;
        transition: all 0.3s ease;
    }
    
    .stTabs [data-baseweb="tab"]:hover {
        color: var(--cyber-cyan);
        border-color: var(--cyber-cyan);
    }
    
    .stTabs [aria-selected="true"] {
        background: rgba(0, 212, 255, 0.1) !important;
        border-color: var(--cyber-cyan) !important;
        color: var(--cyber-cyan) !important;
    }
    
    /* Progress/gauge styling */
    .gauge-container {
        position: relative;
        width: 200px;
        height: 200px;
        margin: 0 auto;
    }
    
    /* Data table styling */
    .data-table {
        width: 100%;
        border-collapse: collapse;
        font-family: 'Share Tech Mono', monospace;
        font-size: 0.9rem;
    }
    
    .data-table th {
        background: var(--cyber-card);
        color: var(--cyber-cyan);
        padding: 12px;
        text-align: left;
        border-bottom: 2px solid var(--cyber-cyan);
        font-family: 'Orbitron', sans-serif;
        font-size: 0.8rem;
        letter-spacing: 1px;
    }
    
    .data-table td {
        padding: 10px 12px;
        border-bottom: 1px solid var(--cyber-border);
        color: var(--cyber-text);
    }
    
    .data-table tr:hover {
        background: rgba(0, 212, 255, 0.05);
    }
    
    /* Hash display */
    .hash-value {
        font-family: 'Share Tech Mono', monospace;
        font-size: 0.75rem;
        color: var(--cyber-green);
        word-break: break-all;
        background: rgba(0, 0, 0, 0.3);
        padding: 4px 8px;
        border-radius: 4px;
    }
    
    /* Sidebar styling */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0d1117 0%, #0a0e14 100%);
        border-right: 1px solid var(--cyber-border);
    }
    
    section[data-testid="stSidebar"] .stButton button {
        width: 100%;
        background: linear-gradient(90deg, var(--cyber-cyan), #00a8cc);
        color: black;
        font-family: 'Orbitron', sans-serif;
        font-weight: 700;
        border: none;
        border-radius: 8px;
        padding: 12px;
        transition: all 0.3s ease;
    }
    
    section[data-testid="stSidebar"] .stButton button:hover {
        box-shadow: var(--glow-cyan);
        transform: translateY(-2px);
    }
    
    /* File uploader */
    .stFileUploader > div {
        background: rgba(13, 17, 23, 0.8);
        border: 2px dashed var(--cyber-border);
        border-radius: 12px;
        transition: all 0.3s ease;
    }
    
    .stFileUploader > div:hover {
        border-color: var(--cyber-cyan);
        box-shadow: var(--glow-cyan);
    }
    
    /* Expander styling */
    .streamlit-expanderHeader {
        font-family: 'Rajdhani', sans-serif;
        font-weight: 600;
        color: var(--cyber-cyan);
        background: rgba(0, 212, 255, 0.05);
        border-radius: 8px;
    }
    
    /* Footer */
    .cyber-footer {
        text-align: center;
        padding: 2rem;
        color: var(--cyber-muted);
        font-family: 'Share Tech Mono', monospace;
        font-size: 0.8rem;
        border-top: 1px solid var(--cyber-border);
        margin-top: 3rem;
        background: transparent;
    }
    
    /* Stylish Hamburger Menu styling for Streamlit's default collapse control */
    [data-testid="collapsedControl"] {
        color: var(--cyber-green) !important;
        background: rgba(2, 5, 2, 0.9) !important;
        border: 1px solid var(--cyber-green) !important;
        border-radius: 8px !important;
        box-shadow: 0 0 10px rgba(0, 255, 136, 0.4) !important;
        top: 1rem !important;
        left: 1rem !important;
        transition: all 0.3s ease !important;
        z-index: 999999 !important;
        padding: 8px !important;
        display: flex !important;
        align-items: center !important;
        justify-content: center !important;
    }
    [data-testid="collapsedControl"]:hover {
        box-shadow: 0 0 20px rgba(0, 255, 136, 0.6) !important;
        transform: scale(1.05) !important;
        background: rgba(0, 255, 136, 0.1) !important;
    }
    /* Let the original icon show, but styled with our color */
    [data-testid="collapsedControl"] svg {
        fill: var(--cyber-green) !important;
        color: var(--cyber-green) !important;
        width: 24px !important;
        height: 24px !important;
    }

    /* Animated icons */
    .cyber-logo-icon {
        display: inline-block;
        animation: float-pulse 3s ease-in-out infinite;
        filter: drop-shadow(0 0 10px rgba(0, 212, 255, 0.6));
    }
    
    .cyber-glitch-text {
        animation: glitch-anim 3s infinite linear alternate-reverse;
        position: relative;
    }

    /* Animations */
    @keyframes float-pulse {
        0% { transform: translateY(0px) scale(1); filter: drop-shadow(0 0 10px rgba(0, 212, 255, 0.5)); }
        50% { transform: translateY(-10px) scale(1.1); filter: drop-shadow(0 0 25px rgba(0, 212, 255, 0.9)); }
        100% { transform: translateY(0px) scale(1); filter: drop-shadow(0 0 10px rgba(0, 212, 255, 0.5)); }
    }
    
    @keyframes glitch-anim {
        0% { text-shadow: -2px 0 red, 2px 0 cyan; }
        20% { text-shadow: 2px 0 red, -2px 0 cyan; }
        40% { text-shadow: -1px 0 red, 1px 0 cyan; }
        60% { text-shadow: 1px 0 red, -1px 0 cyan; }
        80% { text-shadow: -2px 0 red, 2px 0 cyan; }
        100% { text-shadow: 2px 0 red, -2px 0 cyan; }
    }

    @keyframes flicker {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.8; }
    }
    
    @keyframes scan {
        0% { transform: translateY(-100%); }
        100% { transform: translateY(100%); }
    }
    
    /* Hide Streamlit branding */
    #MainMenu { visibility: hidden; }
    footer { visibility: hidden; }
    /* Keep Streamlit header visible so the sidebar toggle remains accessible */
    header { visibility: visible; }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# Helper Functions
# ─────────────────────────────────────────────────────────────────────────────

def get_risk_class(risk_level: str) -> str:
    """Get CSS class for risk level."""
    return {
        "CRITICAL": "score-critical",
        "HIGH": "score-high",
        "MEDIUM": "score-medium",
        "LOW": "score-low"
    }.get(risk_level, "score-low")

def get_risk_badge(risk_level: str) -> str:
    """Get HTML badge for risk level."""
    badge_class = {
        "CRITICAL": "risk-critical",
        "HIGH": "risk-high",
        "MEDIUM": "risk-medium",
        "LOW": "risk-low"
    }.get(risk_level, "risk-low")
    return f'<span class="{badge_class}">{risk_level}</span>'

def create_gauge_svg(score: int, risk_level: str) -> str:
    """Create an SVG gauge visualization for the tamper score."""
    # Colors based on risk
    colors = {
        "CRITICAL": ("#ff0040", "#ff2d60"),
        "HIGH": ("#ff6b35", "#ff8855"),
        "MEDIUM": ("#ffc107", "#ffd54f"),
        "LOW": ("#00ff88", "#50ffaa")
    }
    color1, color2 = colors.get(risk_level, ("#00ff88", "#50ffaa"))
    
    # Calculate arc
    percentage = score / 100
    circumference = 2 * 3.14159 * 45
    dash = circumference * percentage
    gap = circumference - dash
    
    return f'''
    <svg viewBox="0 0 120 120" style="width: 180px; height: 180px;">
        <defs>
            <linearGradient id="gaugeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" style="stop-color:{color1}"/>
                <stop offset="100%" style="stop-color:{color2}"/>
            </linearGradient>
            <filter id="glow">
                <feGaussianBlur stdDeviation="3" result="coloredBlur"/>
                <feMerge>
                    <feMergeNode in="coloredBlur"/>
                    <feMergeNode in="SourceGraphic"/>
                </feMerge>
            </filter>
        </defs>
        <!-- Background circle -->
        <circle cx="60" cy="60" r="45" fill="none" stroke="#1e2530" stroke-width="10"/>
        <!-- Progress arc -->
        <circle cx="60" cy="60" r="45" fill="none" stroke="url(#gaugeGrad)" stroke-width="10"
                stroke-dasharray="{dash} {gap}" stroke-linecap="round"
                transform="rotate(-90 60 60)" filter="url(#glow)"/>
        <!-- Score text -->
        <text x="60" y="55" text-anchor="middle" fill="{color1}" 
              style="font-family: Orbitron, sans-serif; font-size: 24px; font-weight: 900;">
            {score}%
        </text>
        <text x="60" y="75" text-anchor="middle" fill="#8b949e" 
              style="font-family: Share Tech Mono, monospace; font-size: 10px;">
            TAMPER SCORE
        </text>
    </svg>
    '''

# ─────────────────────────────────────────────────────────────────────────────
# Sidebar - File Upload & Controls
# ─────────────────────────────────────────────────────────────────────────────
with st.sidebar:
    # Logo and title
    st.markdown("""
        <div style="text-align: center; padding: 1rem 0;">
            <div class="cyber-logo-icon" style="font-size: 3rem; margin-bottom: 0.5rem;">🛡️</div>
            <div class="cyber-glitch-text" style="font-family: 'Orbitron', sans-serif; font-size: 1.5rem; 
                        font-weight: 900; color: #00d4ff; letter-spacing: 2px;">
                CYBERHOUND
            </div>
            <div style="font-family: 'Share Tech Mono', monospace; font-size: 0.7rem; 
                        color: #8b949e; letter-spacing: 3px;">
                DIGITAL FORENSICS v2.0
            </div>
        </div>
    """, unsafe_allow_html=True)
    
    st.divider()
    
    # File upload
    st.markdown("#### 📁 UPLOAD EVIDENCE")
    uploaded_file = st.file_uploader(
        "Select media file for analysis",
        type=["jpg", "jpeg", "png", "gif", "bmp", "webp", "tiff", "tif", "mp4", "mov", "avi", "mkv", "mp3", "wav", "aac", "flac"],
        help="Supported: Images (JPG, PNG, GIF, BMP, WebP, TIFF), Video (MP4, MOV, AVI, MKV), Audio (MP3, WAV, AAC, FLAC)"
    )

    if uploaded_file:
        from src.utils import is_supported_image, is_supported_video, is_supported_audio
        if is_supported_image(uploaded_file.name):
            st.image(uploaded_file, use_container_width=True)
        elif is_supported_video(uploaded_file.name):
            st.video(uploaded_file)
        elif is_supported_audio(uploaded_file.name):
            st.audio(uploaded_file)
        else:
            st.warning("File format preview not supported", icon="⚠️")
        uploaded_file.seek(0)  # Reset file pointer
    
    st.divider()
    
    # Analysis options
    st.markdown("#### ⚙️ ANALYSIS OPTIONS")
    
    col1, col2 = st.columns(2)
    with col1:
        run_ela = st.checkbox("ELA Analysis", value=True, help="Error Level Analysis")
        run_ai = st.checkbox("AI Detection", value=True, help="Detect AI-generated images")
    with col2:
        run_thumb = st.checkbox("Thumbnail Check", value=True, help="Compare thumbnail")
        run_noise = st.checkbox("Noise Analysis", value=False, help="Analyze noise patterns")
    
    st.divider()
    
    # Export options
    st.markdown("#### 📤 EXPORT OPTIONS")
    export_json = st.checkbox("Export JSON", value=False)
    export_pdf = st.checkbox("Generate PDF Report", value=False, disabled=not HAS_REPORTLAB)
    if not HAS_REPORTLAB:
        st.caption("Install reportlab for PDF export")
    
    st.divider()
    
    # Version info
    st.markdown("""
        <div style="text-align: center; color: #8b949e; font-size: 0.7rem; 
                    font-family: 'Share Tech Mono', monospace;">
            v2.0.0 | PROFESSIONAL EDITION<br/>
            Built for Digital Forensics
        </div>
    """, unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# Main Header
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
    <div class="cyber-header"><span class="cyber-logo-icon" style="font-size: 0.8em; margin-right: 15px;">🛡️</span> CYBERHOUND</div>
    <div class="cyber-subtitle">[ ADVANCED MEDIA FORENSICS & TAMPERING DETECTION ]</div>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# Analysis Processing
# ─────────────────────────────────────────────────────────────────────────────

# Initialize session state
if 'analysis_complete' not in st.session_state:
    st.session_state.analysis_complete = False
if 'results' not in st.session_state:
    st.session_state.results = {}

# Process uploaded file
if uploaded_file:
    # Create temporary file
    with tempfile.NamedTemporaryFile(delete=False, suffix=Path(uploaded_file.name).suffix) as tmp_file:
        tmp_file.write(uploaded_file.getbuffer())
        tmp_path = tmp_file.name
    
    try:
        # Run analysis pipeline with progress
        with st.status("🔍 Initiating forensic analysis...", expanded=True) as status:
            results = {}
            
            # Core analysis
            from src.utils import is_supported_image, get_file_info
            is_img = is_supported_image(tmp_path)
            
            if is_img:
                st.write("📊 Extracting EXIF metadata...")
                from src.exif_parser import parse_exif
                results['exif_data'] = parse_exif(tmp_path)
            else:
                st.write("📊 Extracting file metadata...")
                results['exif_data'] = {
                    "has_exif": False,
                    "file_info": get_file_info(tmp_path),
                    "basic_info": {},
                    "exif_data": {},
                    "gps_data": {},
                }

            st.write("🔬 Analyzing binary structure...")
            from src.hex_analyzer import analyze_hex
            results['hex_data'] = analyze_hex(tmp_path)

            st.write("🎯 Running tampering detection...")
            from src.logic_engine import analyze_image
            results['analysis'] = analyze_image(results['exif_data'], results['hex_data'])

            # Generate hashes
            st.write("🔐 Computing cryptographic hashes...")
            from src.utils import generate_hashes
            results['hashes'] = generate_hashes(tmp_path)

            # Optional analyses (Only for images)
            if run_ela and is_img:
                st.write("🖼️ Performing Error Level Analysis...")
                from src.ela_analyzer import perform_ela
                results['ela'] = perform_ela(tmp_path)

            if run_thumb and is_img:
                st.write("🔎 Analyzing thumbnail data...")
                from src.thumbnail_forensics import analyze_thumbnail
                results['thumbnail'] = analyze_thumbnail(tmp_path)

            if run_ai and is_img:
                st.write("🤖 Detecting AI generation signatures...")
                from src.ai_detector import detect_ai_image
                results['ai_detection'] = detect_ai_image(tmp_path)

            if run_noise and is_img:
                st.write("📈 Analyzing noise patterns...")
                from src.ela_analyzer import analyze_noise
            st.session_state.results = results
            st.session_state.analysis_complete = True
            status.update(label="✅ Analysis complete!", state="complete", expanded=False)
    
    finally:
        # Clean up temporary file
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)

# Get results
results = st.session_state.results
analysis_complete = st.session_state.analysis_complete

# ─────────────────────────────────────────────────────────────────────────────
# Dashboard Section
# ─────────────────────────────────────────────────────────────────────────────
if analysis_complete and results and results.get('analysis') is not None:
    analysis = results['analysis']
    exif_data = results.get('exif_data', {})
    hex_data = results.get('hex_data', {})
    hashes = results.get('hashes')
    
    # Top metrics row
    st.markdown('<div class="section-title">📊 THREAT ASSESSMENT</div>', unsafe_allow_html=True)
    
    col1, col2, col3, col4 = st.columns([1.5, 1, 1, 1])
    
    with col1:
        # Main score gauge
        score = analysis.tamper_score
        risk_level = analysis.risk_level
        st.markdown(
            f'<div style="text-align: center;">{create_gauge_svg(score, risk_level)}</div>',
            unsafe_allow_html=True
        )
        st.markdown(
            f'<div style="text-align: center; margin-top: 10px;">{get_risk_badge(risk_level)}</div>',
            unsafe_allow_html=True
        )
    
    with col2:
        st.markdown("""
            <div class="metric-card">
                <div style="color: #8b949e; font-size: 0.8rem; font-family: 'Share Tech Mono';">RED FLAGS</div>
                <div style="color: #ff0040; font-size: 2.5rem; font-weight: 900; font-family: 'Orbitron';">
        """ + str(len(analysis.red_flags)) + """
                </div>
                <div style="color: #8b949e; font-size: 0.7rem;">DETECTED</div>
            </div>
        """, unsafe_allow_html=True)
    
    with col3:
        detected_format = hex_data.get("magic_bytes", {}).get("detected_format", "Unknown")
        st.markdown(f"""
            <div class="metric-card">
                <div style="color: #8b949e; font-size: 0.8rem; font-family: 'Share Tech Mono';">FORMAT</div>
                <div style="color: #00d4ff; font-size: 1.5rem; font-weight: 700; font-family: 'Orbitron';">
                    {detected_format}
                </div>
                <div style="color: #8b949e; font-size: 0.7rem;">VERIFIED</div>
            </div>
        """, unsafe_allow_html=True)
    
    with col4:
        has_exif = "YES" if exif_data.get("has_exif") else "NO"
        exif_color = "#00ff88" if exif_data.get("has_exif") else "#ff6b35"
        st.markdown(f"""
            <div class="metric-card">
                <div style="color: #8b949e; font-size: 0.8rem; font-family: 'Share Tech Mono';">EXIF DATA</div>
                <div style="color: {exif_color}; font-size: 1.5rem; font-weight: 700; font-family: 'Orbitron';">
                    {has_exif}
                </div>
                <div style="color: #8b949e; font-size: 0.7rem;">PRESENT</div>
            </div>
        """, unsafe_allow_html=True)
    
    st.divider()
    
    # ─────────────────────────────────────────────────────────────────────────
    # Red Flags Section
    # ─────────────────────────────────────────────────────────────────────────
    st.markdown('<div class="section-title">🚩 ANOMALY DETECTION</div>', unsafe_allow_html=True)
    
    if analysis.red_flags:
        for flag in analysis.red_flags:
            severity = flag.severity
            if severity == "critical":
                icon = "🔴"
                css_class = "flag-critical"
            elif severity == "warning":
                icon = "🟡"
                css_class = "flag-warning"
            else:
                icon = "🔵"
                css_class = "flag-info"
            
            st.markdown(f"""
                <div class="{css_class}">
                    <div style="font-family: 'Orbitron', sans-serif; font-weight: 600; margin-bottom: 5px;">
                        {icon} {flag.category.upper()}
                    </div>
                    <div style="color: #c9d1d9; font-family: 'Rajdhani', sans-serif;">
                        {flag.message}
                    </div>
                    <div style="color: #8b949e; font-size: 0.8rem; margin-top: 5px; font-family: 'Share Tech Mono';">
                        Impact: +{flag.score_impact}% | {flag.technical_detail if flag.technical_detail else ''}
                    </div>
                </div>
            """, unsafe_allow_html=True)
    else:
        st.markdown("""
            <div class="flag-info" style="border-color: #00ff88;">
                <div style="font-family: 'Orbitron', sans-serif; font-weight: 600; color: #00ff88;">
                    ✓ NO ANOMALIES DETECTED
                </div>
                <div style="color: #c9d1d9; font-family: 'Rajdhani', sans-serif;">
                    Image appears authentic with no significant tampering indicators.
                </div>
            </div>
        """, unsafe_allow_html=True)
    
    st.divider()
    
    # ─────────────────────────────────────────────────────────────────────────
    # Detailed Analysis Tabs
    # ─────────────────────────────────────────────────────────────────────────
    st.markdown('<div class="section-title">🔬 DETAILED ANALYSIS</div>', unsafe_allow_html=True)
    
    tabs = st.tabs([
        "📋 EXIF DATA",
        "🔐 HASHES",
        "🧬 STRUCTURE",
        "🖼️ ELA",
        "🤖 AI DETECTION",
        "📷 THUMBNAIL"
    ])
    
    # EXIF Tab
    with tabs[0]:
        if exif_data.get("has_exif"):
            exif_info = exif_data.get("exif_data", {})
            file_info = exif_data.get("file_info", {})
            gps_data = exif_data.get("gps_data", {})
            
            col1, col2 = st.columns(2)
            
            with col1:
                st.markdown("##### 📷 Camera Information")
                camera_data = {
                    "Make": exif_info.get("camera_make", "N/A"),
                    "Model": exif_info.get("camera_model", "N/A"),
                    "Software": exif_info.get("software", "N/A"),
                    "Orientation": exif_info.get("orientation", "N/A"),
                }
                for key, value in camera_data.items():
                    if value and value != "N/A":
                        st.markdown(f"**{key}:** `{value}`")
            
            with col2:
                st.markdown("##### ⏱️ Timestamps")
                time_data = {
                    "Original": exif_info.get("datetime_original", "N/A"),
                    "Digitized": exif_info.get("datetime_digitized", "N/A"),
                }
                for key, value in time_data.items():
                    if value and value != "N/A":
                        st.markdown(f"**{key}:** `{value}`")
            
            # GPS Data
            if gps_data.get("coordinates_decimal"):
                st.markdown("##### 📍 GPS Location")
                st.success(f"**Coordinates:** {gps_data['coordinates_decimal']}")
                if gps_data.get("altitude"):
                    st.info(f"**Altitude:** {gps_data['altitude']} meters")
            
            # Exposure settings
            st.markdown("##### 📸 Exposure Settings")
            exp_col1, exp_col2, exp_col3, exp_col4 = st.columns(4)
            with exp_col1:
                st.metric("Exposure", exif_info.get("exposure_time", "N/A"))
            with exp_col2:
                st.metric("F-Number", exif_info.get("f_number", "N/A"))
            with exp_col3:
                st.metric("ISO", exif_info.get("iso_speed", "N/A"))
            with exp_col4:
                st.metric("Focal Length", exif_info.get("focal_length", "N/A"))
        else:
            st.warning("⚠️ No EXIF metadata found in this image.")
    
    # Hashes Tab
    with tabs[1]:
        if hashes:
            st.markdown("##### 🔐 Cryptographic Hash Values")
            st.caption("These values uniquely identify this file. Any modification will change these hashes.")
            
            hash_data = [
                ("MD5", hashes.md5),
                ("SHA-1", hashes.sha1),
                ("SHA-256", hashes.sha256),
                ("SHA-512", hashes.sha512[:64] + "..."),
            ]
            
            for algo, value in hash_data:
                st.markdown(f"""
                    <div style="margin: 10px 0; padding: 10px; background: rgba(0,0,0,0.3); border-radius: 8px;">
                        <div style="color: #00d4ff; font-family: 'Orbitron'; font-size: 0.8rem; margin-bottom: 5px;">{algo}</div>
                        <div class="hash-value">{value}</div>
                    </div>
                """, unsafe_allow_html=True)
            
            st.markdown(f"**File Size:** {format_file_size(hashes.file_size)}")
            st.markdown(f"**Generated:** {hashes.generated_at}")
    
    # Structure Tab
    with tabs[2]:
        if hex_data.get("jpeg_analysis"):
            jpeg = hex_data["jpeg_analysis"]
            magic = hex_data.get("magic_bytes", {})
            
            st.markdown("##### 🔍 File Signature")
            st.code(f"Magic Bytes: {magic.get('raw_bytes_display', 'N/A')}\nDetected: {magic.get('detected_format', 'Unknown')}")
            
            col1, col2, col3 = st.columns(3)
            with col1:
                valid = "✓ VALID" if jpeg.get("structure_valid") else "✗ INVALID"
                color = "#00ff88" if jpeg.get("structure_valid") else "#ff0040"
                st.markdown(f"**Structure:** <span style='color:{color}'>{valid}</span>", unsafe_allow_html=True)
            with col2:
                st.markdown(f"**Markers:** {jpeg.get('marker_count', 0)}")
            with col3:
                quality = jpeg.get("estimated_quality")
                if quality:
                    st.markdown(f"**Quality:** {quality}%")
            
            # Marker list
            with st.expander("📋 JPEG Markers", expanded=False):
                markers = jpeg.get("markers", [])[:20]
                marker_text = "\n".join([
                    f"[0x{m['offset']:04X}] {m['type']:>8} | {m['name']}"
                    for m in markers
                ])
                st.code(marker_text, language="text")
        else:
            magic = hex_data.get("magic_bytes", {})
            st.info(f"File format: {magic.get('detected_format', 'Unknown')}")
            st.caption("Detailed structure analysis available for JPEG files.")
    
    # ELA Tab
    with tabs[3]:
        ela_result = results.get('ela')
        if ela_result and ela_result.performed:
            col1, col2 = st.columns([2, 1])
            
            with col1:
                st.markdown("##### 🖼️ Error Level Analysis Visualization")
                if ela_result.ela_image_base64:
                    st.image(
                        f"data:image/png;base64,{ela_result.ela_image_base64}",
                        caption="ELA Output - Bright areas may indicate manipulation",
                        use_container_width=True
                    )
            
            with col2:
                st.markdown("##### 📊 ELA Metrics")
                
                likelihood_color = {
                    "HIGH": "#ff0040",
                    "MEDIUM": "#ffc107",
                    "LOW": "#00ff88"
                }.get(ela_result.manipulation_likelihood, "#00d4ff")
                
                st.markdown(f"""
                    <div class="metric-card">
                        <div style="color: #8b949e; font-size: 0.8rem;">MANIPULATION</div>
                        <div style="color: {likelihood_color}; font-size: 1.2rem; font-weight: 700;">
                            {ela_result.manipulation_likelihood}
                        </div>
                    </div>
                """, unsafe_allow_html=True)
                
                st.metric("Max Difference", f"{ela_result.max_difference:.1f}")
                st.metric("Mean Difference", f"{ela_result.mean_difference:.1f}")
                st.metric("Suspicious Regions", ela_result.suspicious_regions)
                
                st.markdown("##### 📝 Notes")
                for note in ela_result.notes:
                    st.markdown(f"• {note}")
        elif ela_result:
            st.warning("ELA analysis could not be performed.")
            for note in ela_result.notes:
                st.caption(note)
        else:
            st.info("Enable ELA Analysis in sidebar options to view this analysis.")
    
    # AI Detection Tab
    with tabs[4]:
        ai_result = results.get('ai_detection')
        if ai_result:
            col1, col2 = st.columns([1, 2])
            
            with col1:
                if ai_result.is_ai_generated:
                    st.markdown("""
                        <div style="text-align: center; padding: 2rem; background: rgba(255,0,64,0.1); 
                                    border-radius: 12px; border: 1px solid #ff0040;">
                            <div style="font-size: 3rem;">🤖</div>
                            <div style="font-family: 'Orbitron'; color: #ff0040; font-size: 1.2rem; 
                                        font-weight: 700; margin-top: 10px;">AI DETECTED</div>
                            <div style="color: #8b949e; margin-top: 5px;">Confidence: """ + ai_result.confidence + """</div>
                        </div>
                    """, unsafe_allow_html=True)
                else:
                    st.markdown("""
                        <div style="text-align: center; padding: 2rem; background: rgba(0,255,136,0.1); 
                                    border-radius: 12px; border: 1px solid #00ff88;">
                            <div style="font-size: 3rem;">📷</div>
                            <div style="font-family: 'Orbitron'; color: #00ff88; font-size: 1.2rem; 
                                        font-weight: 700; margin-top: 10px;">AUTHENTIC</div>
                            <div style="color: #8b949e; margin-top: 5px;">No AI signatures found</div>
                        </div>
                    """, unsafe_allow_html=True)
            
            with col2:
                if ai_result.detected_generator:
                    st.markdown(f"##### 🔍 Detected Generator: **{ai_result.detected_generator}**")
                
                st.markdown("##### 📋 Indicators Found")
                if ai_result.indicators:
                    for indicator in ai_result.indicators:
                        st.markdown(f"• {indicator}")
                else:
                    st.caption("No AI generation indicators detected.")
                
                st.markdown("##### 📝 Analysis Notes")
                for note in ai_result.notes:
                    st.markdown(f"• {note}")
        else:
            st.info("Enable AI Detection in sidebar options to view this analysis.")
    
    # Thumbnail Tab
    with tabs[5]:
        thumb_result = results.get('thumbnail')
        if thumb_result:
            if thumb_result.thumbnail_found:
                col1, col2 = st.columns(2)
                
                with col1:
                    st.markdown("##### 📷 Embedded Thumbnail")
                    if thumb_result.thumbnail_info and thumb_result.thumbnail_info.thumbnail_base64:
                        st.image(
                            f"data:image/png;base64,{thumb_result.thumbnail_info.thumbnail_base64}",
                            caption=f"Size: {thumb_result.thumbnail_info.width}x{thumb_result.thumbnail_info.height}",
                            width=200
                        )
                
                with col2:
                    st.markdown("##### 📊 Comparison Results")
                    
                    susp_color = "#ff0040" if thumb_result.is_suspicious else "#00ff88"
                    st.markdown(f"""
                        <div class="metric-card">
                            <div style="color: #8b949e; font-size: 0.8rem;">SUSPICION LEVEL</div>
                            <div style="color: {susp_color}; font-size: 1.2rem; font-weight: 700;">
                                {thumb_result.suspicion_level}
                            </div>
                        </div>
                    """, unsafe_allow_html=True)
                    
                    if thumb_result.structural_similarity is not None:
                        st.metric("Structural Similarity", f"{thumb_result.structural_similarity:.2%}")
                    if thumb_result.color_difference is not None:
                        st.metric("Color Difference", f"{thumb_result.color_difference:.1f}")
                    
                    st.markdown("##### 📝 Findings")
                    for finding in thumb_result.findings:
                        st.markdown(f"• {finding}")
            else:
                st.info("No embedded thumbnail found in this image.")
        else:
            st.info("Enable Thumbnail Check in sidebar options to view this analysis.")
    
    st.divider()
    
    # ─────────────────────────────────────────────────────────────────────────
    # Recommendations Section
    # ─────────────────────────────────────────────────────────────────────────
    if analysis.recommendations:
        st.markdown('<div class="section-title">💡 RECOMMENDATIONS</div>', unsafe_allow_html=True)
        
        for i, rec in enumerate(analysis.recommendations, 1):
            st.markdown(f"""
                <div style="background: rgba(0, 212, 255, 0.05); padding: 12px 15px; 
                            border-radius: 8px; margin: 8px 0; border-left: 3px solid #00d4ff;">
                    <span style="color: #00d4ff; font-family: 'Orbitron'; font-weight: 600;">{i}.</span>
                    <span style="color: #c9d1d9; font-family: 'Rajdhani';">{rec}</span>
                </div>
            """, unsafe_allow_html=True)
    
    # ─────────────────────────────────────────────────────────────────────────
    # Export Section
    # ─────────────────────────────────────────────────────────────────────────
    if export_json or export_pdf:
        st.markdown('<div class="section-title">📤 EXPORT</div>', unsafe_allow_html=True)
        
        # Prepare export data
        export_data = {
            "tamper_score": analysis.tamper_score,
            "risk_level": analysis.risk_level,
            "has_exif": exif_data.get("has_exif"),
            "detected_format": hex_data.get("magic_bytes", {}).get("detected_format"),
            "file_info": exif_data.get("file_info", {}),
            "exif_data": exif_data.get("exif_data", {}),
            "gps_data": exif_data.get("gps_data", {}),
            "hashes": {
                "md5": hashes.md5,
                "sha1": hashes.sha1,
                "sha256": hashes.sha256,
            } if hashes else {},
            "red_flags": [
                {
                    "severity": f.severity,
                    "category": f.category,
                    "message": f.message,
                    "score_impact": f.score_impact,
                    "technical_detail": f.technical_detail
                }
                for f in analysis.red_flags
            ],
            "recommendations": analysis.recommendations,
            "jpeg_analysis": hex_data.get("jpeg_analysis", {}),
        }
        
        # Add optional analysis results
        if results.get('ela') and results['ela'].performed:
            export_data['ela_analysis'] = {
                "performed": True,
                "max_difference": results['ela'].max_difference,
                "mean_difference": results['ela'].mean_difference,
                "suspicious_regions": results['ela'].suspicious_regions,
                "manipulation_likelihood": results['ela'].manipulation_likelihood,
            }
        
        if results.get('ai_detection'):
            export_data['ai_detection'] = {
                "is_ai_generated": results['ai_detection'].is_ai_generated,
                "confidence": results['ai_detection'].confidence,
                "detected_generator": results['ai_detection'].detected_generator,
                "indicators": results['ai_detection'].indicators,
            }
        
        col1, col2 = st.columns(2)
        
        with col1:
            if export_json:
                import json
                json_str = json.dumps(export_data, indent=2, default=str)
                st.download_button(
                    label="📥 Download JSON Report",
                    data=json_str,
                    file_name=f"cyberhound_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    mime="application/json"
                )
        
        with col2:
            if export_pdf and HAS_REPORTLAB:
                from src.report_generator import generate_pdf_report, ReportConfig
                config = ReportConfig(
                    title="CyberHound Forensic Analysis Report",
                    analyst_name="CyberHound v2.0 Automated Analysis"
                )
                
                # Create temp file path for PDF (must close file before re-opening on Windows)
                tmp_pdf_path = None
                try:
                    with tempfile.NamedTemporaryFile(delete=False, suffix='.pdf') as tmp_pdf:
                        tmp_pdf_path = tmp_pdf.name
                    
                    if generate_pdf_report(export_data, tmp_pdf_path, config):
                        with open(tmp_pdf_path, 'rb') as f:
                            pdf_data = f.read()
                        
                        st.download_button(
                            label="📥 Download PDF Report",
                            data=pdf_data,
                            file_name=f"cyberhound_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                            mime="application/pdf"
                        )
                finally:
                    if tmp_pdf_path and os.path.exists(tmp_pdf_path):
                        os.unlink(tmp_pdf_path)

else:
    # Welcome screen when no file is uploaded
    st.markdown("""
        <div style="text-align: center; padding: 4rem 2rem;">
            <div class="cyber-logo-icon" style="font-size: 5rem; margin-bottom: 1rem;">🛡️</div>
            <div class="cyber-glitch-text" style="font-family: 'Orbitron', sans-serif; font-size: 1.5rem; color: #00d4ff; 
                        margin-bottom: 1rem; letter-spacing: 2px;">
                AWAITING EVIDENCE
            </div>
            <div style="font-family: 'Share Tech Mono', monospace; color: #8b949e; 
                        max-width: 500px; margin: 0 auto; line-height: 1.8;">
                Upload an image file to begin forensic analysis.<br/>
                CyberHound will examine metadata, binary structure,<br/>
                and visual patterns for tampering indicators.
            </div>
        </div>
        
        <div style="display: flex; justify-content: center; gap: 2rem; flex-wrap: wrap; margin-top: 3rem;">
            <div class="metric-card" style="width: 200px;">
                <div style="font-size: 2rem;">📊</div>
                <div style="color: #00d4ff; font-family: 'Orbitron'; margin-top: 10px;">EXIF ANALYSIS</div>
                <div style="color: #8b949e; font-size: 0.8rem; margin-top: 5px;">Metadata extraction</div>
            </div>
            <div class="metric-card" style="width: 200px;">
                <div style="font-size: 2rem;">🔬</div>
                <div style="color: #00d4ff; font-family: 'Orbitron'; margin-top: 10px;">HEX FORENSICS</div>
                <div style="color: #8b949e; font-size: 0.8rem; margin-top: 5px;">Binary structure</div>
            </div>
            <div class="metric-card" style="width: 200px;">
                <div style="font-size: 2rem;">🖼️</div>
                <div style="color: #00d4ff; font-family: 'Orbitron'; margin-top: 10px;">ELA DETECTION</div>
                <div style="color: #8b949e; font-size: 0.8rem; margin-top: 5px;">Error level analysis</div>
            </div>
            <div class="metric-card" style="width: 200px;">
                <div style="font-size: 2rem;">🤖</div>
                <div style="color: #00d4ff; font-family: 'Orbitron'; margin-top: 10px;">AI DETECTION</div>
                <div style="color: #8b949e; font-size: 0.8rem; margin-top: 5px;">Synthetic images</div>
            </div>
        </div>
    """, unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# Footer
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
    <div class="cyber-footer">
        <div style="color: #00d4ff; font-family: 'Orbitron'; margin-bottom: 5px;">
            <span class="cyber-logo-icon" style="font-size: 1.2em;">🛡️</span> <span class="cyber-glitch-text">CYBERHOUND</span> v2.0
        </div>
        <div>
            Professional Digital Forensics Tool | For Investigative Purposes Only<br/>
            © 2026 Bismaya Labs | All Rights Reserved
        </div>
    </div>
""", unsafe_allow_html=True)
