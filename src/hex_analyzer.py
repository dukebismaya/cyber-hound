"""
CyberHound Hex Analyzer Module
Analyzes binary structure of image files for forensic investigation.
"""

from pathlib import Path
from typing import Any, Optional
from dataclasses import dataclass
from enum import Enum


# ─────────────────────────────────────────────────────────────────────────────
# Magic Bytes Definitions
# ─────────────────────────────────────────────────────────────────────────────

class SupportedFormat(Enum):
    """Supported multimedia formats with their magic byte signatures."""
    JPEG = "JPEG"
    PNG = "PNG"
    GIF = "GIF"
    BMP = "BMP"
    WEBP = "WEBP"
    TIFF_LE = "TIFF (Little Endian)"
    TIFF_BE = "TIFF (Big Endian)"
    
    # Video Formats
    MP4 = "MP4"
    MOV = "QuickTime"
    AVI = "AVI"
    MKV = "Matroska"
    WEBM = "WebM"
    FLV = "Flash Video"

    # Audio Formats
    MP3 = "MP3"
    WAV = "WAVE"
    FLAC = "FLAC"
    OGG = "OGG"
    AAC = "AAC"
    WMA = "Windows Media Audio"
    M4A = "M4A"

    UNKNOWN = "Unknown"


# Magic bytes signatures for common image/media formats
# Format: (bytes_sequence, offset, format_type)
MAGIC_SIGNATURES = [
    (b'\xFF\xD8\xFF', 0, SupportedFormat.JPEG),           # JPEG: FF D8 FF
    (b'\x89PNG\r\n\x1a\n', 0, SupportedFormat.PNG),       # PNG: 89 50 4E 47 0D 0A 1A 0A
    (b'GIF87a', 0, SupportedFormat.GIF),                  # GIF87a
    (b'GIF89a', 0, SupportedFormat.GIF),                  # GIF89a
    (b'BM', 0, SupportedFormat.BMP),                      # BMP: 42 4D
    (b'RIFF', 0, SupportedFormat.WEBP),                   # WEBP: RIFF....WEBP (check WEBP at offset 8)
    (b'II\x2A\x00', 0, SupportedFormat.TIFF_LE),          # TIFF Little Endian
    (b'MM\x00\x2A', 0, SupportedFormat.TIFF_BE),          # TIFF Big Endian
    
    # Video Signatures - ftyp box is at offset 4 (after 4-byte size), handled specially
    (b'ftyp', 4, SupportedFormat.MP4),                    # ISO Base Media / MP4 (brand checked in logic)
    (b'RIFF', 0, SupportedFormat.AVI),                    # Needs 'AVI ' at offset 8 (handled via logic)
    (b'\x1A\x45\xDF\xA3', 0, SupportedFormat.MKV),
    (b'\x1A\x45\xDF\xA3', 0, SupportedFormat.WEBM),       # MKV and WebM share EBML header
    (b'FLV\x01', 0, SupportedFormat.FLV),
    
    # Audio Signatures
    (b'ID3', 0, SupportedFormat.MP3),
    (b'\xFF\xFB', 0, SupportedFormat.MP3),                # MP3 without ID3
    (b'\xFF\xF3', 0, SupportedFormat.MP3),
    (b'\xFF\xF2', 0, SupportedFormat.MP3),
    (b'RIFF', 0, SupportedFormat.WAV),                    # Needs 'WAVE' at offset 8 (handled via logic)
    (b'fLaC', 0, SupportedFormat.FLAC),
    (b'OggS', 0, SupportedFormat.OGG),
    (b'\xFF\xF1', 0, SupportedFormat.AAC),                # AAC ADTS frame sync
    (b'\xFF\xF9', 0, SupportedFormat.AAC),                # AAC ADTS frame sync
    (b'\x30\x26\xB2\x75', 0, SupportedFormat.WMA),        # ASF/WMA header GUID
]


# ─────────────────────────────────────────────────────────────────────────────
# JPEG Marker Definitions
# ─────────────────────────────────────────────────────────────────────────────

# JPEG markers are two-byte sequences starting with 0xFF
JPEG_MARKERS = {
    0xD8: "SOI (Start of Image)",
    0xD9: "EOI (End of Image)",
    0xDA: "SOS (Start of Scan)",
    0xDB: "DQT (Define Quantization Table)",
    0xC0: "SOF0 (Baseline DCT)",
    0xC1: "SOF1 (Extended Sequential DCT)",
    0xC2: "SOF2 (Progressive DCT)",
    0xC4: "DHT (Define Huffman Table)",
    0xDD: "DRI (Define Restart Interval)",
    0xE0: "APP0 (JFIF)",
    0xE1: "APP1 (EXIF/XMP)",
    0xE2: "APP2 (ICC Profile)",
    0xED: "APP13 (Photoshop IRB)",
    0xEE: "APP14 (Adobe)",
    0xFE: "COM (Comment)",
}


@dataclass
class QuantizationTable:
    """Represents a JPEG quantization table."""
    table_id: int              # Table identifier (0-3)
    precision: int             # 0 = 8-bit, 1 = 16-bit
    offset: int                # Byte offset in file
    values: list[int]          # 64 quantization values (8x8 matrix)
    quality_estimate: float    # Estimated JPEG quality (0-100)


@dataclass
class MarkerInfo:
    """Information about a JPEG marker segment."""
    marker_type: int           # Marker type byte (e.g., 0xDB for DQT)
    marker_name: str           # Human-readable name
    offset: int                # Byte offset in file
    length: int                # Segment length (excluding marker)


# ─────────────────────────────────────────────────────────────────────────────
# HexAnalyzer Class
# ─────────────────────────────────────────────────────────────────────────────

class HexAnalyzer:
    """
    Analyzes binary structure of image files.
    
    Performs low-level hex analysis to verify file signatures,
    extract markers, and identify potential tampering indicators.
    """
    
    def __init__(self, file_path: str | Path):
        """
        Initialize analyzer with file path.
        
        Args:
            file_path: Path to the image file to analyze.
        """
        self.file_path = Path(file_path)
        self._data: Optional[bytes] = None
    
    def analyze(self) -> dict[str, Any]:
        """
        Perform full binary analysis of the image file.
        
        Returns:
            Dictionary containing all analysis results.
        """
        if not self.file_path.exists():
            raise FileNotFoundError(f"File not found: {self.file_path}")
        
        # Load file data
        self._data = self.file_path.read_bytes()
        data = self._data  # Local variable to avoid Pylance warnings
        
        # Detect actual format from magic bytes
        format_info = self.check_magic_bytes()
        
        result = {
            "file_info": {
                "filename": self.file_path.name,
                "extension": self.file_path.suffix.lower(),
                "size_bytes": len(data),
            },
            "magic_bytes": format_info,
            "format_verified": format_info["detected_format"] != SupportedFormat.UNKNOWN.value,
            "extension_mismatch": self._check_extension_mismatch(format_info),
        }
        
        # JPEG-specific analysis
        if format_info["detected_format"] == SupportedFormat.JPEG.value:
            result["jpeg_analysis"] = self._analyze_jpeg()
        else:
            result["jpeg_analysis"] = None
        
        return result
    
    def check_magic_bytes(self) -> dict[str, Any]:
        """
        Check the file's magic bytes to determine actual format.
        
        Magic bytes are the first few bytes of a file that identify
        its format, regardless of file extension.
        
        Returns:
            Dictionary with magic byte analysis results.
        """
        if self._data is None:
            self._data = self.file_path.read_bytes()
        
        # Get first 16 bytes for signature detection
        header = self._data[:16]
        
        result = {
            "raw_bytes_hex": header[:8].hex().upper(),
            "raw_bytes_display": " ".join(f"{b:02X}" for b in header[:8]),
            "detected_format": SupportedFormat.UNKNOWN.value,
            "signature_valid": False,
        }
        
        # Check against known signatures
        for signature, offset, format_type in MAGIC_SIGNATURES:
            if self._data[offset:offset + len(signature)] == signature:
                # Special handling for WEBP (need to verify "WEBP" at offset 8)
                if format_type == SupportedFormat.WEBP:
                    if self._data[8:12] != b'WEBP':
                        continue
                # Special handling for AVI (needs "AVI " at offset 8)
                elif format_type == SupportedFormat.AVI:
                    if self._data[8:12] != b'AVI ':
                        continue
                # Special handling for WAV (needs "WAVE" at offset 8)
                elif format_type == SupportedFormat.WAV:
                    if self._data[8:12] != b'WAVE':
                        continue
                # Special handling for MP4/MOV - detect brand at offset 8
                elif format_type == SupportedFormat.MP4:
                    brand = self._data[8:12]
                    # QuickTime brand indicates MOV
                    if brand == b'qt  ':
                        result["detected_format"] = SupportedFormat.MOV.value
                        result["signature_valid"] = True
                        result["signature_hex"] = (signature + brand).hex().upper()
                        result["ftyp_brand"] = brand.decode('latin-1', errors='replace').strip()
                        return result
                    # M4A brand indicates audio-only MP4
                    elif brand in (b'M4A ', b'M4B ', b'M4P '):
                        result["detected_format"] = SupportedFormat.MP4.value
                        result["signature_valid"] = True
                        result["signature_hex"] = (signature + brand).hex().upper()
                        result["ftyp_brand"] = brand.decode('latin-1', errors='replace').strip()
                        result["is_audio_container"] = True
                        return result

                result["detected_format"] = format_type.value
                result["signature_valid"] = True
                result["signature_hex"] = signature.hex().upper()
                # For ftyp-based formats, also store the brand
                if signature == b'ftyp' and len(self._data) >= 12:
                    brand = self._data[8:12]
                    result["ftyp_brand"] = brand.decode('latin-1', errors='replace').strip()
                break
        
        return result
    
    def _check_extension_mismatch(self, format_info: dict) -> dict[str, Any]:
        """
        Check if file extension matches detected format.
        
        A mismatch could indicate file manipulation or renaming.
        """
        extension = self.file_path.suffix.lower()
        detected = format_info["detected_format"]
        
        # Map extensions to expected formats
        extension_map = {
            ".jpg": SupportedFormat.JPEG.value,
            ".jpeg": SupportedFormat.JPEG.value,
            ".png": SupportedFormat.PNG.value,
            ".gif": SupportedFormat.GIF.value,
            ".bmp": SupportedFormat.BMP.value,
            ".webp": SupportedFormat.WEBP.value,
            ".tif": [SupportedFormat.TIFF_LE.value, SupportedFormat.TIFF_BE.value],
            ".tiff": [SupportedFormat.TIFF_LE.value, SupportedFormat.TIFF_BE.value],
            ".mp4": SupportedFormat.MP4.value,
            ".aac": SupportedFormat.AAC.value,
            ".mov": SupportedFormat.MOV.value,
            ".avi": SupportedFormat.AVI.value,
            ".mkv": SupportedFormat.MKV.value,
            ".webm": [SupportedFormat.WEBM.value, SupportedFormat.MKV.value],
            ".flv": SupportedFormat.FLV.value,
            ".mp3": SupportedFormat.MP3.value,
            ".wav": SupportedFormat.WAV.value,
            ".flac": SupportedFormat.FLAC.value,
            ".ogg": SupportedFormat.OGG.value,
            ".m4a": [SupportedFormat.MP4.value, SupportedFormat.M4A.value],  # M4A uses MP4 container
            ".wma": SupportedFormat.WMA.value,
        }
        
        expected = extension_map.get(extension)
        
        if expected is None:
            return {
                "mismatch": False,
                "message": f"Unknown extension: {extension}",
                "is_suspicious": False,
            }
        
        # Handle TIFF which has two valid signatures
        if isinstance(expected, list):
            is_match = detected in expected
        else:
            is_match = detected == expected
        
        return {
            "mismatch": not is_match,
            "expected_format": expected if not isinstance(expected, list) else expected[0],
            "actual_format": detected,
            "is_suspicious": not is_match and detected != SupportedFormat.UNKNOWN.value,
            "message": "Extension matches content" if is_match else f"Extension '{extension}' but content is {detected}",
        }
    
    def _analyze_jpeg(self) -> dict[str, Any]:
        """
        Perform JPEG-specific structure analysis.
        
        Extracts markers, quantization tables, and structural information.
        """
        markers = self._extract_jpeg_markers()
        dqt_tables = self._extract_dqt_tables()
        
        # Verify JPEG structure integrity
        has_soi = any(m.marker_type == 0xD8 for m in markers)
        has_eoi = any(m.marker_type == 0xD9 for m in markers)
        has_sos = any(m.marker_type == 0xDA for m in markers)
        
        return {
            "structure_valid": has_soi and has_eoi and has_sos,
            "has_soi": has_soi,
            "has_eoi": has_eoi,
            "markers": [
                {
                    "type": f"0x{m.marker_type:02X}",
                    "name": m.marker_name,
                    "offset": m.offset,
                    "length": m.length,
                }
                for m in markers
            ],
            "marker_count": len(markers),
            "quantization_tables": [
                {
                    "table_id": t.table_id,
                    "precision": "8-bit" if t.precision == 0 else "16-bit",
                    "offset": t.offset,
                    "quality_estimate": t.quality_estimate,
                    "values": t.values,
                }
                for t in dqt_tables
            ],
            "dqt_count": len(dqt_tables),
            "estimated_quality": self._estimate_jpeg_quality(dqt_tables),
        }
    
    def _extract_jpeg_markers(self) -> list[MarkerInfo]:
        """
        Extract all JPEG markers from the file.
        
        JPEG markers are two-byte sequences: 0xFF followed by marker type.
        Most markers have a length field indicating segment size.
        """
        markers = []
        pos = 0
        data = self._data
        
        if data is None:
            return markers
        
        while pos < len(data) - 1:
            # Look for marker prefix 0xFF
            if data[pos] != 0xFF:
                pos += 1
                continue
            
            # Skip padding bytes (multiple 0xFF)
            while pos < len(data) - 1 and data[pos + 1] == 0xFF:
                pos += 1
            
            if pos >= len(data) - 1:
                break
            
            marker_type = data[pos + 1]
            
            # Skip 0xFF00 (escaped 0xFF in image data)
            if marker_type == 0x00:
                pos += 2
                continue
            
            # Get marker name
            marker_name = JPEG_MARKERS.get(marker_type, f"Unknown (0x{marker_type:02X})")
            
            # Determine segment length
            # SOI, EOI, and RST markers have no length field
            if marker_type in (0xD8, 0xD9) or 0xD0 <= marker_type <= 0xD7:
                length = 0
            elif pos + 3 < len(data):
                # Length is stored as big-endian 16-bit value (includes length bytes)
                length = (data[pos + 2] << 8) | data[pos + 3]
            else:
                length = 0
            
            markers.append(MarkerInfo(
                marker_type=marker_type,
                marker_name=marker_name,
                offset=pos,
                length=length,
            ))
            
            # Move to next marker
            if length > 0:
                pos += 2 + length  # marker (2) + segment length
            else:
                pos += 2  # Just the marker
            
            # Stop after EOI
            if marker_type == 0xD9:
                break
        
        return markers
    
    def _extract_dqt_tables(self) -> list[QuantizationTable]:
        """
        Extract Define Quantization Table (DQT) markers.
        
        DQT tables contain the quantization values used during JPEG compression.
        These values are forensically significant as they can indicate:
        - Compression quality level
        - Software used to create/edit the image
        - Multiple compression passes (re-saving)
        """
        tables = []
        pos = 0
        data = self._data
        
        if data is None:
            return tables
        
        while pos < len(data) - 1:
            # Find DQT marker (0xFFDB)
            if data[pos] != 0xFF or data[pos + 1] != 0xDB:
                pos += 1
                continue
            
            # Parse DQT segment
            if pos + 4 >= len(data):
                break
            
            segment_length = (data[pos + 2] << 8) | data[pos + 3]
            segment_end = pos + 2 + segment_length
            
            # DQT segment can contain multiple tables
            table_pos = pos + 4  # After marker and length
            
            while table_pos < segment_end:
                # First byte: precision (upper 4 bits) and table ID (lower 4 bits)
                pq_tq = data[table_pos]
                precision = (pq_tq >> 4) & 0x0F  # 0 = 8-bit, 1 = 16-bit
                table_id = pq_tq & 0x0F
                
                # Table size: 64 values, either 8-bit or 16-bit each
                value_size = 1 if precision == 0 else 2
                table_size = 64 * value_size
                
                if table_pos + 1 + table_size > len(data):
                    break
                
                # Extract quantization values
                values = []
                for i in range(64):
                    val_pos = table_pos + 1 + (i * value_size)
                    if precision == 0:
                        values.append(data[val_pos])
                    else:
                        values.append((data[val_pos] << 8) | data[val_pos + 1])
                
                # Estimate quality from quantization values
                quality = self._estimate_quality_from_table(values)
                
                tables.append(QuantizationTable(
                    table_id=table_id,
                    precision=precision,
                    offset=table_pos,
                    values=values,
                    quality_estimate=quality,
                ))
                
                table_pos += 1 + table_size
            
            pos = segment_end
        
        return tables
    
    def _estimate_quality_from_table(self, values: list[int]) -> float:
        """
        Estimate JPEG quality from quantization table values.
        
        Uses the standard JPEG luminance quantization table as reference.
        Lower quantization values = higher quality.
        """
        # Standard JPEG luminance quantization table (quality 50)
        std_luminance = [
            16, 11, 10, 16, 24, 40, 51, 61,
            12, 12, 14, 19, 26, 58, 60, 55,
            14, 13, 16, 24, 40, 57, 69, 56,
            14, 17, 22, 29, 51, 87, 80, 62,
            18, 22, 37, 56, 68, 109, 103, 77,
            24, 35, 55, 64, 81, 104, 113, 92,
            49, 64, 78, 87, 103, 121, 120, 101,
            72, 92, 95, 98, 112, 100, 103, 99,
        ]
        
        if not values or len(values) != 64:
            return 0.0
        
        # Calculate ratio of actual to standard table
        total_ratio = sum(v / s if s > 0 else 1 for v, s in zip(values, std_luminance))
        avg_ratio = total_ratio / 64
        
        # Convert ratio to quality estimate (inverse relationship)
        # ratio < 1 means higher quality than 50, ratio > 1 means lower
        if avg_ratio < 1:
            quality = 50 + (1 - avg_ratio) * 50
        else:
            quality = 50 / avg_ratio
        
        return round(min(100, max(0, quality)), 1)
    
    def _estimate_jpeg_quality(self, tables: list[QuantizationTable]) -> Optional[float]:
        """
        Estimate overall JPEG quality from all quantization tables.
        
        Typically, table 0 is luminance and table 1 is chrominance.
        We primarily use the luminance table for quality estimation.
        """
        if not tables:
            return None
        
        # Prefer luminance table (usually table ID 0)
        luminance_table = next((t for t in tables if t.table_id == 0), tables[0])
        return luminance_table.quality_estimate


# ─────────────────────────────────────────────────────────────────────────────
# Convenience Functions
# ─────────────────────────────────────────────────────────────────────────────

def check_magic_bytes(file_path: str | Path) -> dict[str, Any]:
    """
    Check file's magic bytes to determine actual format.
    
    Args:
        file_path: Path to the image file.
        
    Returns:
        Dictionary with format detection results.
        
    Example:
        >>> result = check_magic_bytes("image.jpg")
        >>> print(result["detected_format"])
        'JPEG'
    """
    analyzer = HexAnalyzer(file_path)
    analyzer._data = Path(file_path).read_bytes()
    return analyzer.check_magic_bytes()


def analyze_hex(file_path: str | Path) -> dict[str, Any]:
    """
    Perform full hex analysis on an image file.
    
    Args:
        file_path: Path to the image file.
        
    Returns:
        Dictionary containing all analysis results.
        
    Example:
        >>> result = analyze_hex("photo.jpg")
        >>> print(result["jpeg_analysis"]["estimated_quality"])
        85.0
    """
    analyzer = HexAnalyzer(file_path)
    return analyzer.analyze()


# ─────────────────────────────────────────────────────────────────────────────
# Module Test
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    import json
    
    if len(sys.argv) < 2:
        print("Usage: python hex_analyzer.py <image_path>")
        sys.exit(1)
    
    image_path = sys.argv[1]
    
    try:
        result = analyze_hex(image_path)
        
        # Don't print raw DQT values (too verbose)
        if result.get("jpeg_analysis") and result["jpeg_analysis"].get("quantization_tables"):
            for table in result["jpeg_analysis"]["quantization_tables"]:
                table["values"] = f"[64 values, first: {table['values'][0]}]"
        
        print(json.dumps(result, indent=2, default=str))
        
    except FileNotFoundError as e:
        print(f"Error: {e}")
        sys.exit(1)
