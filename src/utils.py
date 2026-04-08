"""
CyberHound Utilities Module
Common utilities, helpers, and hash generation functions.
"""

import hashlib
import os
from pathlib import Path
from typing import Any, Optional, BinaryIO
from dataclasses import dataclass
from datetime import datetime
import io


# ─────────────────────────────────────────────────────────────────────────────
# Hash Generation
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class FileHashes:
    """Container for file hash values."""
    md5: str
    sha1: str
    sha256: str
    sha512: str
    file_size: int
    generated_at: str


def generate_hashes(file_path: str | Path | BinaryIO, chunk_size: int = 8192) -> FileHashes:
    """
    Generate multiple cryptographic hashes for a file.
    
    Computes MD5, SHA1, SHA256, and SHA512 hashes in a single pass
    for efficiency. These hashes are essential for evidence integrity
    in forensic investigations.
    
    Args:
        file_path: Path to file or file-like object
        chunk_size: Size of chunks to read (default 8KB)
        
    Returns:
        FileHashes object containing all hash values
        
    Example:
        >>> hashes = generate_hashes("evidence.jpg")
        >>> print(hashes.sha256)
        'a1b2c3d4...'
    """
    md5_hash = hashlib.md5()
    sha1_hash = hashlib.sha1()
    sha256_hash = hashlib.sha256()
    sha512_hash = hashlib.sha512()
    
    file_size = 0
    
    if isinstance(file_path, (str, Path)):
        file_path = Path(file_path)
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(chunk_size), b''):
                md5_hash.update(chunk)
                sha1_hash.update(chunk)
                sha256_hash.update(chunk)
                sha512_hash.update(chunk)
                file_size += len(chunk)
    else:
        # Handle file-like object
        file_path.seek(0)
        for chunk in iter(lambda: file_path.read(chunk_size), b''):
            md5_hash.update(chunk)
            sha1_hash.update(chunk)
            sha256_hash.update(chunk)
            sha512_hash.update(chunk)
            file_size += len(chunk)
        file_path.seek(0)  # Reset position
    
    return FileHashes(
        md5=md5_hash.hexdigest(),
        sha1=sha1_hash.hexdigest(),
        sha256=sha256_hash.hexdigest(),
        sha512=sha512_hash.hexdigest(),
        file_size=file_size,
        generated_at=datetime.utcnow().isoformat() + 'Z'
    )


def quick_hash(data: bytes) -> str:
    """Generate a quick SHA256 hash from bytes."""
    return hashlib.sha256(data).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
# File Utilities
# ─────────────────────────────────────────────────────────────────────────────

def get_file_info(file_path: str | Path) -> dict[str, Any]:
    """
    Get comprehensive file information.
    
    Returns file system metadata including size, timestamps,
    and calculated hashes.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    
    stat = path.stat()
    
    return {
        "filename": path.name,
        "extension": path.suffix.lower(),
        "full_path": str(path.absolute()),
        "size_bytes": stat.st_size,
        "size_human": format_file_size(stat.st_size),
        "created_at": datetime.fromtimestamp(stat.st_ctime).isoformat(),
        "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        "accessed_at": datetime.fromtimestamp(stat.st_atime).isoformat(),
    }


def format_file_size(size_bytes: int | float) -> str:
    """Format file size in human-readable format."""
    size = float(size_bytes)
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} PB"


# ─────────────────────────────────────────────────────────────────────────────
# Supported Formats
# ─────────────────────────────────────────────────────────────────────────────

# Image format support
SUPPORTED_IMAGE_FORMATS = {
    '.jpg': 'JPEG',
    '.jpeg': 'JPEG',
    '.png': 'PNG',
    '.gif': 'GIF',
    '.bmp': 'BMP',
    '.webp': 'WebP',
    '.tif': 'TIFF',
    '.tiff': 'TIFF',
    '.heic': 'HEIC',
    '.heif': 'HEIF',
    '.raw': 'RAW',
    '.cr2': 'Canon RAW',
    '.nef': 'Nikon RAW',
    '.arw': 'Sony RAW',
}

# Video format support
SUPPORTED_VIDEO_FORMATS = {
    '.mp4': 'MP4',
    '.mov': 'QuickTime',
    '.avi': 'AVI',
    '.mkv': 'Matroska',
    '.wmv': 'Windows Media',
    '.flv': 'Flash Video',
    '.webm': 'WebM',
    '.m4v': 'MPEG-4',
}

# Audio format support
SUPPORTED_AUDIO_FORMATS = {
    '.mp3': 'MP3',
    '.wav': 'WAV',
    '.aac': 'AAC',
    '.flac': 'FLAC',
    '.ogg': 'OGG',
    '.m4a': 'M4A',
    '.wma': 'Windows Media Audio',
}


def is_supported_image(file_path: str | Path) -> bool:
    """Check if file is a supported image format."""
    ext = Path(file_path).suffix.lower()
    return ext in SUPPORTED_IMAGE_FORMATS


def is_supported_video(file_path: str | Path) -> bool:
    """Check if file is a supported video format."""
    ext = Path(file_path).suffix.lower()
    return ext in SUPPORTED_VIDEO_FORMATS


def is_supported_audio(file_path: str | Path) -> bool:
    """Check if file is a supported audio format."""
    ext = Path(file_path).suffix.lower()
    return ext in SUPPORTED_AUDIO_FORMATS


def get_format_type(file_path: str | Path) -> str:
    """Get the format type of a file."""
    ext = Path(file_path).suffix.lower()
    if ext in SUPPORTED_IMAGE_FORMATS:
        return SUPPORTED_IMAGE_FORMATS[ext]
    if ext in SUPPORTED_VIDEO_FORMATS:
        return SUPPORTED_VIDEO_FORMATS[ext]
    if ext in SUPPORTED_AUDIO_FORMATS:
        return SUPPORTED_AUDIO_FORMATS[ext]
    return "Unknown"


# ─────────────────────────────────────────────────────────────────────────────
# Severity and Risk Calculations
# ─────────────────────────────────────────────────────────────────────────────

def calculate_risk_level(score: int) -> str:
    """Calculate risk level from numeric score."""
    if score >= 80:
        return "CRITICAL"
    elif score >= 50:
        return "HIGH"
    elif score >= 25:
        return "MEDIUM"
    else:
        return "LOW"


def get_risk_color(risk_level: str) -> str:
    """Get color code for risk level."""
    colors = {
        "CRITICAL": "#ff0040",
        "HIGH": "#ff6b35",
        "MEDIUM": "#ffc107",
        "LOW": "#00ff88",
    }
    return colors.get(risk_level, "#ffffff")


def get_severity_color(severity: str) -> str:
    """Get color code for severity level."""
    colors = {
        "critical": "#ff0040",
        "warning": "#ffc107",
        "info": "#00d4ff",
    }
    return colors.get(severity.lower(), "#ffffff")


# ─────────────────────────────────────────────────────────────────────────────
# Hex Display Utilities
# ─────────────────────────────────────────────────────────────────────────────

def hex_dump(data: bytes, offset: int = 0, length: int = 256, bytes_per_line: int = 16) -> str:
    """
    Generate a formatted hex dump of binary data.
    
    Creates a classic hex dump display with offset, hex values,
    and ASCII representation.
    
    Args:
        data: Binary data to dump
        offset: Starting offset to display
        length: Number of bytes to display
        bytes_per_line: Bytes per line (default 16)
        
    Returns:
        Formatted hex dump string
    """
    lines = []
    chunk = data[offset:offset + length]
    
    for i in range(0, len(chunk), bytes_per_line):
        line_bytes = chunk[i:i + bytes_per_line]
        
        # Offset
        hex_offset = f"{offset + i:08X}"
        
        # Hex values
        hex_values = ' '.join(f"{b:02X}" for b in line_bytes)
        hex_values = hex_values.ljust(bytes_per_line * 3 - 1)
        
        # ASCII representation
        ascii_repr = ''.join(
            chr(b) if 32 <= b < 127 else '.'
            for b in line_bytes
        )
        
        lines.append(f"{hex_offset}  {hex_values}  |{ascii_repr}|")
    
    return '\n'.join(lines)


def bytes_to_hex_string(data: bytes, separator: str = ' ') -> str:
    """Convert bytes to formatted hex string."""
    return separator.join(f"{b:02X}" for b in data)


# ─────────────────────────────────────────────────────────────────────────────
# Timestamp Utilities
# ─────────────────────────────────────────────────────────────────────────────

def parse_exif_datetime(datetime_str: str) -> Optional[datetime]:
    """
    Parse EXIF datetime string to datetime object.
    
    EXIF uses format: YYYY:MM:DD HH:MM:SS
    """
    if not datetime_str:
        return None
    
    try:
        return datetime.strptime(datetime_str, "%Y:%m:%d %H:%M:%S")
    except ValueError:
        try:
            return datetime.strptime(datetime_str, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None


def format_datetime_forensic(dt: datetime) -> str:
    """Format datetime in forensic-standard format."""
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


# ─────────────────────────────────────────────────────────────────────────────
# Module Test
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python utils.py <file_path>")
        sys.exit(1)
    
    file_path = sys.argv[1]
    
    print("=" * 60)
    print("CyberHound File Analysis")
    print("=" * 60)
    
    # File info
    info = get_file_info(file_path)
    print(f"\nFile: {info['filename']}")
    print(f"Size: {info['size_human']}")
    print(f"Modified: {info['modified_at']}")
    
    # Hashes
    print("\nGenerating cryptographic hashes...")
    hashes = generate_hashes(file_path)
    print(f"MD5:    {hashes.md5}")
    print(f"SHA1:   {hashes.sha1}")
    print(f"SHA256: {hashes.sha256}")
    print(f"SHA512: {hashes.sha512[:32]}...")
    
    # Hex dump preview
    print("\nHex dump (first 128 bytes):")
    with open(file_path, 'rb') as f:
        data = f.read(128)
    print(hex_dump(data, length=128))
