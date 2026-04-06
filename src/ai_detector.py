"""
CyberHound AI-Generated Image Detector
Detects signatures of AI-generated images (DALL-E, Midjourney, Stable Diffusion, etc.)
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional, TYPE_CHECKING
from dataclasses import dataclass, field

# Type stubs for optional dependencies
if TYPE_CHECKING:
    from PIL import Image as PILImage
    import numpy as np
    import numpy.typing as npt
    import exifread

# Runtime imports
try:
    from PIL import Image
    import exifread
    HAS_PIL = True
except ImportError:
    Image = None  # type: ignore
    exifread = None  # type: ignore
    HAS_PIL = False

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    np = None  # type: ignore
    HAS_NUMPY = False


# ─────────────────────────────────────────────────────────────────────────────
# AI Generator Signatures
# ─────────────────────────────────────────────────────────────────────────────

# Known AI image generator signatures in metadata
AI_GENERATOR_SIGNATURES = {
    "DALL-E": [
        "dall-e",
        "openai",
        "dalle",
    ],
    "Midjourney": [
        "midjourney",
        "mj",
    ],
    "Stable Diffusion": [
        "stable diffusion",
        "sd",
        "stablediffusion",
        "automatic1111",
        "a1111",
        "invoke",
        "comfyui",
        "dreamstudio",
    ],
    "Adobe Firefly": [
        "firefly",
        "adobe firefly",
    ],
    "Other AI": [
        "ai generated",
        "ai-generated",
        "artificial intelligence",
        "neural network",
        "gan",
        "generative",
        "leonardo.ai",
        "playground ai",
        "nightcafe",
        "artbreeder",
        "deep dream",
        "wombo",
    ]
}

# XMP namespaces where AI tools often leave signatures
XMP_AI_INDICATORS = [
    "dream:",
    "sd:",
    "midjourney:",
    "dalle:",
    "openai:",
    "stability:",
]


@dataclass
class AIDetectionResult:
    """Result of AI-generated image detection."""
    is_ai_generated: bool
    confidence: str                    # "HIGH", "MEDIUM", "LOW", "UNKNOWN"
    detected_generator: Optional[str]  # Which AI tool was detected
    detection_method: str              # How it was detected
    indicators: list[str]              # All found indicators
    metadata_findings: dict[str, Any]  # Relevant metadata
    visual_analysis: dict[str, Any]    # Visual pattern analysis
    notes: list[str]


# ─────────────────────────────────────────────────────────────────────────────
# AI Detection Class
# ─────────────────────────────────────────────────────────────────────────────

class AIImageDetector:
    """
    Detects AI-generated images through metadata and visual analysis.
    
    Detection methods:
    1. Metadata analysis - Look for AI tool signatures in EXIF/XMP
    2. Resolution patterns - AI images often have specific resolutions
    3. Visual artifacts - Characteristic patterns of AI generation
    4. Noise patterns - AI images have different noise characteristics
    5. File structure - Missing expected camera metadata
    """
    
    # Common AI image resolutions
    AI_RESOLUTIONS = {
        (1024, 1024): ["DALL-E 3", "Stable Diffusion"],
        (1792, 1024): ["DALL-E 3"],
        (1024, 1792): ["DALL-E 3"],
        (512, 512): ["Stable Diffusion 1.x"],
        (768, 768): ["Stable Diffusion 2.x"],
        (1344, 768): ["Midjourney"],
        (768, 1344): ["Midjourney"],
        (1456, 816): ["Midjourney"],
        (2048, 2048): ["Midjourney", "DALL-E 3"],
    }
    
    def __init__(self):
        """Initialize AI detector."""
        pass
    
    def detect(self, image_path: str | Path) -> AIDetectionResult:
        """
        Analyze image for AI generation indicators.
        
        Args:
            image_path: Path to image file
            
        Returns:
            AIDetectionResult with findings
        """
        indicators = []
        metadata_findings = {}
        visual_analysis = {}
        notes = []
        detected_generator = None
        
        # 1. Metadata analysis
        meta_result = self._analyze_metadata(image_path)
        indicators.extend(meta_result["indicators"])
        metadata_findings = meta_result["findings"]
        if meta_result["detected_generator"]:
            detected_generator = meta_result["detected_generator"]
        
        # 2. Resolution analysis
        res_result = self._analyze_resolution(image_path)
        if res_result["suspicious"]:
            indicators.append(f"AI-typical resolution: {res_result['resolution']}")
            if res_result["likely_generators"]:
                notes.append(f"Resolution matches: {', '.join(res_result['likely_generators'])}")
        
        # 3. Visual analysis (if numpy available)
        if HAS_NUMPY and HAS_PIL:
            visual_analysis = self._analyze_visual_patterns(image_path)
            if visual_analysis.get("ai_indicators"):
                indicators.extend(visual_analysis["ai_indicators"])
        
        # 4. Check for missing camera metadata
        if self._check_missing_camera_data(image_path):
            indicators.append("No camera metadata (Make/Model/DateTime)")
            notes.append("Authentic photos typically contain camera information")
        
        # Determine confidence and result
        confidence = self._calculate_confidence(indicators, detected_generator)
        is_ai = len(indicators) >= 2 or detected_generator is not None
        
        detection_method = "metadata" if detected_generator else (
            "pattern_analysis" if indicators else "no_detection"
        )
        
        return AIDetectionResult(
            is_ai_generated=is_ai,
            confidence=confidence,
            detected_generator=detected_generator,
            detection_method=detection_method,
            indicators=indicators,
            metadata_findings=metadata_findings,
            visual_analysis=visual_analysis,
            notes=notes if notes else ["No definitive AI indicators found"]
        )
    
    def _analyze_metadata(self, image_path: str | Path) -> dict[str, Any]:
        """
        Search metadata for AI generator signatures.
        """
        result: dict[str, Any] = {
            "indicators": [],
            "findings": {},
            "detected_generator": None
        }
        
        if exifread is None:
            return result
        
        try:
            with open(image_path, 'rb') as f:
                tags = exifread.process_file(f, details=True)
            
            # Convert all tags to string for searching
            searchable_text = ""
            for key, value in tags.items():
                str_key = str(key).lower()
                str_value = str(value).lower()
                searchable_text += f" {str_key} {str_value} "
                
                # Store interesting findings
                if any(term in str_key for term in ['software', 'creator', 'artist', 'comment', 'description']):
                    result["findings"][str(key)] = str(value)
            
            # Search for AI signatures
            for generator, signatures in AI_GENERATOR_SIGNATURES.items():
                for sig in signatures:
                    if sig.lower() in searchable_text:
                        result["indicators"].append(f"Found '{sig}' in metadata")
                        result["detected_generator"] = generator
                        break
                if result["detected_generator"]:
                    break
            
            # Check for XMP AI indicators
            for indicator in XMP_AI_INDICATORS:
                if indicator.lower() in searchable_text:
                    result["indicators"].append(f"AI-related XMP namespace: {indicator}")
            
        except Exception as e:
            result["findings"]["error"] = str(e)
        
        return result
    
    def _analyze_resolution(self, image_path: str | Path) -> dict[str, Any]:
        """
        Check if image resolution matches common AI outputs.
        """
        result: dict[str, Any] = {
            "resolution": None,
            "suspicious": False,
            "likely_generators": []
        }
        
        if Image is None:
            return result
        
        try:
            with Image.open(image_path) as img:
                width, height = img.size
                result["resolution"] = f"{width}x{height}"
                
                # Check exact matches
                if (width, height) in self.AI_RESOLUTIONS:
                    result["suspicious"] = True
                    result["likely_generators"] = self.AI_RESOLUTIONS[(width, height)]
                elif (height, width) in self.AI_RESOLUTIONS:
                    result["suspicious"] = True
                    result["likely_generators"] = self.AI_RESOLUTIONS[(height, width)]
                
                # Check for perfect squares (common in AI)
                if width == height and width in [256, 512, 768, 1024, 2048]:
                    result["suspicious"] = True
                    if not result["likely_generators"]:
                        result["likely_generators"] = ["Generic AI"]
                        
        except Exception:
            pass
        
        return result
    
    def _analyze_visual_patterns(self, image_path: str | Path) -> dict[str, Any]:
        """
        Analyze visual patterns characteristic of AI images.
        """
        result: dict[str, Any] = {
            "ai_indicators": [],
            "texture_uniformity": None,
            "edge_consistency": None
        }
        
        if Image is None or np is None:
            return result
        
        try:
            img = Image.open(image_path).convert('RGB')
            img_array = np.array(img, dtype=np.float32)
            
            # 1. Check texture uniformity (AI often too smooth)
            texture_score = self._measure_texture(img_array)
            result["texture_uniformity"] = texture_score
            
            if texture_score < 10:
                result["ai_indicators"].append("Unusually smooth texture (AI characteristic)")
            
            # 2. Check for repeating patterns (tiling artifacts)
            has_patterns = self._check_repeating_patterns(img_array)
            if has_patterns:
                result["ai_indicators"].append("Detected repeating patterns")
            
            # 3. Color distribution analysis
            color_score = self._analyze_color_distribution(img_array)
            if color_score > 0.8:
                result["ai_indicators"].append("Unusual color distribution")
                
        except Exception:
            pass
        
        return result
    
    def _measure_texture(self, img_array: Any) -> float:
        """Measure image texture using local variance."""
        if np is None:
            return 0.0
        
        if len(img_array.shape) == 3:
            gray = np.mean(img_array, axis=2)
        else:
            gray = img_array
        
        # Calculate local variance using a sliding window approach
        from scipy import ndimage
        
        # Local mean
        local_mean = ndimage.uniform_filter(gray, size=5)
        # Local variance
        local_var = ndimage.uniform_filter(gray**2, size=5) - local_mean**2
        
        return float(np.mean(local_var))
    
    def _check_repeating_patterns(self, img_array: Any) -> bool:
        """Check for repeating/tiling patterns using autocorrelation."""
        if np is None:
            return False
        
        try:
            if len(img_array.shape) == 3:
                gray = np.mean(img_array, axis=2)
            else:
                gray = img_array
            
            # Simplified check: compare quadrants
            h, w = gray.shape
            q1 = gray[:h//2, :w//2]
            q2 = gray[:h//2, w//2:]
            q3 = gray[h//2:, :w//2]
            q4 = gray[h//2:, w//2:]
            
            # Check if any quadrants are suspiciously similar
            def similarity(a: Any, b: Any) -> float:
                # Resize to same shape
                min_h = min(a.shape[0], b.shape[0])
                min_w = min(a.shape[1], b.shape[1])
                a = a[:min_h, :min_w]
                b = b[:min_h, :min_w]
                if np is None:
                    return 0.0
                return float(np.corrcoef(a.flatten(), b.flatten())[0, 1])
            
            # High correlation between distant regions is suspicious
            if abs(similarity(q1, q4)) > 0.9 or abs(similarity(q2, q3)) > 0.9:
                return True
                
        except Exception:
            pass
        
        return False
    
    def _analyze_color_distribution(self, img_array: Any) -> float:
        """
        Analyze color distribution for AI characteristics.
        Returns score 0-1, higher = more suspicious.
        """
        if np is None:
            return 0.0
        
        try:
            # Check for unusual color clustering
            # AI images sometimes have unnatural color gradients
            
            # Flatten and get unique color count
            h, w = img_array.shape[:2]
            colors = img_array.reshape(-1, 3)
            
            # Calculate color variance
            color_std = np.std(colors, axis=0)
            
            # Unusually uniform colors are suspicious
            if np.mean(color_std) < 30:
                return 0.9
            
            # Check for unnatural saturation patterns
            r, g, b = colors[:, 0], colors[:, 1], colors[:, 2]
            max_rgb = np.maximum(np.maximum(r, g), b)
            min_rgb = np.minimum(np.minimum(r, g), b)
            saturation = np.where(max_rgb > 0, (max_rgb - min_rgb) / max_rgb, 0)
            
            # Hyper-saturated images are more common in AI
            if np.mean(saturation) > 0.7:
                return 0.7
                
        except Exception:
            pass
        
        return 0.0
    
    def _check_missing_camera_data(self, image_path: str | Path) -> bool:
        """Check if typical camera metadata is missing."""
        if exifread is None:
            return True  # Can't check EXIF = assume suspicious
        
        try:
            with open(image_path, 'rb') as f:
                tags = exifread.process_file(f, details=False)
            
            # Check for camera indicators
            has_make = 'Image Make' in tags
            has_model = 'Image Model' in tags
            has_datetime = 'EXIF DateTimeOriginal' in tags or 'Image DateTime' in tags
            
            # If none of these exist, likely not from a camera
            return not (has_make or has_model or has_datetime)
            
        except Exception:
            return True  # Can't read EXIF = suspicious
    
    def _calculate_confidence(self, indicators: list[str], detected_generator: Optional[str]) -> str:
        """Calculate detection confidence level."""
        if detected_generator:
            return "HIGH"
        
        indicator_count = len(indicators)
        
        if indicator_count >= 4:
            return "HIGH"
        elif indicator_count >= 2:
            return "MEDIUM"
        elif indicator_count >= 1:
            return "LOW"
        else:
            return "UNKNOWN"


# ─────────────────────────────────────────────────────────────────────────────
# Convenience Function
# ─────────────────────────────────────────────────────────────────────────────

def detect_ai_image(image_path: str | Path) -> AIDetectionResult:
    """
    Convenience function to detect AI-generated images.
    
    Args:
        image_path: Path to image file
        
    Returns:
        AIDetectionResult with findings
    """
    detector = AIImageDetector()
    return detector.detect(image_path)


# ─────────────────────────────────────────────────────────────────────────────
# Module Test
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python ai_detector.py <image_path>")
        sys.exit(1)
    
    image_path = sys.argv[1]
    
    print("=" * 60)
    print("CyberHound AI Image Detection")
    print("=" * 60)
    
    result = detect_ai_image(image_path)
    
    print(f"\nAI Generated: {result.is_ai_generated}")
    print(f"Confidence: {result.confidence}")
    print(f"Detection Method: {result.detection_method}")
    
    if result.detected_generator:
        print(f"Detected Generator: {result.detected_generator}")
    
    print(f"\nIndicators Found ({len(result.indicators)}):")
    for indicator in result.indicators:
        print(f"  🔹 {indicator}")
    
    if result.metadata_findings:
        print("\nRelevant Metadata:")
        for key, value in result.metadata_findings.items():
            print(f"  {key}: {value[:50]}..." if len(str(value)) > 50 else f"  {key}: {value}")
    
    print("\nNotes:")
    for note in result.notes:
        print(f"  - {note}")
