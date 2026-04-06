"""
CyberHound ELA (Error Level Analysis) Module
Detects image manipulation through compression artifact analysis.
"""

import io
from pathlib import Path
from typing import Any, Optional, Tuple, TYPE_CHECKING
from dataclasses import dataclass
import base64

# Optional dependencies with proper type handling
HAS_NUMPY = False
HAS_PIL = False

try:
    from PIL import Image, ImageChops, ImageEnhance, ImageFilter
    HAS_PIL = True
except ImportError:
    Image = None  # type: ignore
    ImageChops = None  # type: ignore
    ImageEnhance = None  # type: ignore
    ImageFilter = None  # type: ignore

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    np = None  # type: ignore


# ─────────────────────────────────────────────────────────────────────────────
# ELA Data Classes
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ELAResult:
    """Result of Error Level Analysis."""
    performed: bool
    ela_image_base64: Optional[str]  # Base64 encoded ELA visualization
    max_difference: float             # Maximum pixel difference (0-255)
    mean_difference: float            # Mean difference across image
    std_deviation: float              # Standard deviation of differences
    suspicious_regions: int           # Count of suspicious high-difference regions
    manipulation_likelihood: str      # "LOW", "MEDIUM", "HIGH"
    quality_used: int                 # JPEG quality used for analysis
    notes: list[str]


@dataclass
class NoiseAnalysisResult:
    """Result of noise pattern analysis."""
    performed: bool
    noise_level: float
    noise_uniformity: float           # 0-1, higher = more uniform (authentic)
    inconsistent_regions: int
    manipulation_likelihood: str
    notes: list[str]


# ─────────────────────────────────────────────────────────────────────────────
# ELA Analyzer Class
# ─────────────────────────────────────────────────────────────────────────────

class ELAAnalyzer:
    """
    Performs Error Level Analysis on images.
    
    ELA works by re-saving the image at a known quality level and
    comparing the result with the original. Areas that have been
    modified will show different compression artifacts than the
    original parts of the image.
    
    High-contrast areas in the ELA output indicate potential manipulation.
    """
    
    def __init__(self, quality: int = 90):
        """
        Initialize ELA analyzer.
        
        Args:
            quality: JPEG quality level for re-compression (default 90)
        """
        self.quality = quality
    
    def analyze(self, image_path: str | Path) -> ELAResult:
        """
        Perform ELA on an image file.
        
        Args:
            image_path: Path to the image file
            
        Returns:
            ELAResult containing analysis findings
        """
        if not HAS_NUMPY or not HAS_PIL or Image is None or np is None:
            return ELAResult(
                performed=False,
                ela_image_base64=None,
                max_difference=0,
                mean_difference=0,
                std_deviation=0,
                suspicious_regions=0,
                manipulation_likelihood="UNKNOWN",
                quality_used=self.quality,
                notes=["NumPy/Pillow not available for ELA analysis"]
            )
        
        # At this point, we know Image, ImageChops, ImageEnhance, np are available
        assert Image is not None and ImageChops is not None and ImageEnhance is not None
        assert np is not None
        
        try:
            # Load original image
            original = Image.open(image_path).convert('RGB')
            
            # Re-save at specified quality
            buffer = io.BytesIO()
            original.save(buffer, format='JPEG', quality=self.quality)
            buffer.seek(0)
            
            # Load re-compressed image
            recompressed = Image.open(buffer).convert('RGB')
            
            # Calculate difference
            diff = ImageChops.difference(original, recompressed)
            
            # Enhance the difference for visualization
            extrema = diff.getextrema()
            # getextrema returns tuple of (min, max) for grayscale or list of tuples for RGB
            if isinstance(extrema, tuple) and len(extrema) == 2 and isinstance(extrema[0], (int, float)):
                # Grayscale image
                max_diff = extrema[1]
            else:
                # RGB image - extrema is list of tuples
                max_diff = max(ex[1] for ex in extrema if isinstance(ex, tuple))  # type: ignore
            
            if max_diff == 0:
                max_diff = 1  # Avoid division by zero
            
            # Ensure max_diff is a number for division
            max_diff_val = float(max_diff) if isinstance(max_diff, (int, float)) else 1.0
            scale = 255.0 / max_diff_val
            ela_image = ImageEnhance.Brightness(diff).enhance(scale)
            
            # Convert ELA image to base64 for display
            ela_buffer = io.BytesIO()
            ela_image.save(ela_buffer, format='PNG')
            ela_base64 = base64.b64encode(ela_buffer.getvalue()).decode('utf-8')
            
            # Statistical analysis
            diff_array = np.array(diff)
            max_difference = float(np.max(diff_array))
            mean_difference = float(np.mean(diff_array))
            std_deviation = float(np.std(diff_array))
            
            # Detect suspicious regions (high difference clusters)
            suspicious_regions = self._detect_suspicious_regions(diff_array)
            
            # Determine manipulation likelihood
            manipulation_likelihood = self._assess_likelihood(
                max_difference, mean_difference, std_deviation, suspicious_regions
            )
            
            notes = self._generate_notes(
                max_difference, mean_difference, suspicious_regions
            )
            
            return ELAResult(
                performed=True,
                ela_image_base64=ela_base64,
                max_difference=max_difference,
                mean_difference=mean_difference,
                std_deviation=std_deviation,
                suspicious_regions=suspicious_regions,
                manipulation_likelihood=manipulation_likelihood,
                quality_used=self.quality,
                notes=notes
            )
            
        except Exception as e:
            return ELAResult(
                performed=False,
                ela_image_base64=None,
                max_difference=0,
                mean_difference=0,
                std_deviation=0,
                suspicious_regions=0,
                manipulation_likelihood="UNKNOWN",
                quality_used=self.quality,
                notes=[f"ELA analysis failed: {str(e)}"]
            )
    
    def _detect_suspicious_regions(self, diff_array: Any, threshold: int = 30) -> int:
        """
        Detect clusters of high-difference pixels.
        
        Args:
            diff_array: NumPy array of difference image
            threshold: Pixel difference threshold
            
        Returns:
            Count of suspicious region clusters
        """
        if np is None:
            return 0
        
        # Convert to grayscale if RGB
        if len(diff_array.shape) == 3:
            gray_diff = np.mean(diff_array, axis=2)
        else:
            gray_diff = diff_array
        
        # Find pixels above threshold
        high_diff_mask = gray_diff > threshold
        
        # Count connected regions (simplified)
        # We use a grid-based approach for efficiency
        grid_size = 32
        h, w = high_diff_mask.shape
        suspicious_count = 0
        
        for y in range(0, h, grid_size):
            for x in range(0, w, grid_size):
                region = high_diff_mask[y:y+grid_size, x:x+grid_size]
                if np.mean(region) > 0.2:  # More than 20% of region is high-diff
                    suspicious_count += 1
        
        return suspicious_count
    
    def _assess_likelihood(
        self,
        max_diff: float,
        mean_diff: float,
        std_dev: float,
        suspicious_regions: int
    ) -> str:
        """Assess manipulation likelihood based on statistics."""
        score = 0
        
        # High max difference
        if max_diff > 100:
            score += 30
        elif max_diff > 50:
            score += 15
        
        # High mean difference
        if mean_diff > 20:
            score += 25
        elif mean_diff > 10:
            score += 10
        
        # High standard deviation (uneven changes)
        if std_dev > 30:
            score += 25
        elif std_dev > 15:
            score += 10
        
        # Suspicious regions
        if suspicious_regions > 10:
            score += 30
        elif suspicious_regions > 5:
            score += 15
        elif suspicious_regions > 2:
            score += 5
        
        if score >= 60:
            return "HIGH"
        elif score >= 30:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _generate_notes(
        self,
        max_diff: float,
        mean_diff: float,
        suspicious_regions: int
    ) -> list[str]:
        """Generate human-readable notes about findings."""
        notes = []
        
        if max_diff > 100:
            notes.append("Very high local differences detected - possible editing")
        elif max_diff > 50:
            notes.append("Moderate local differences detected")
        
        if mean_diff > 20:
            notes.append("High overall difference - image may be heavily modified")
        
        if suspicious_regions > 10:
            notes.append(f"Multiple suspicious regions ({suspicious_regions}) detected")
        elif suspicious_regions > 5:
            notes.append(f"Some suspicious regions ({suspicious_regions}) detected")
        
        if not notes:
            notes.append("ELA patterns appear consistent with original capture")
        
        return notes


# ─────────────────────────────────────────────────────────────────────────────
# Noise Analysis
# ─────────────────────────────────────────────────────────────────────────────

class NoiseAnalyzer:
    """
    Analyzes noise patterns to detect splicing and manipulation.
    
    Authentic photos have consistent noise patterns from the camera sensor.
    Manipulated images often have inconsistent noise where different
    parts of the image were combined.
    """
    
    def analyze(self, image_path: str | Path) -> NoiseAnalysisResult:
        """
        Analyze noise patterns in an image.
        
        Args:
            image_path: Path to image file
            
        Returns:
            NoiseAnalysisResult with analysis findings
        """
        if not HAS_NUMPY or not HAS_PIL or Image is None or np is None:
            return NoiseAnalysisResult(
                performed=False,
                noise_level=0,
                noise_uniformity=0,
                inconsistent_regions=0,
                manipulation_likelihood="UNKNOWN",
                notes=["NumPy/Pillow not available for noise analysis"]
            )
        
        try:
            img = Image.open(image_path).convert('RGB')
            img_array = np.array(img, dtype=np.float32)
            
            # Extract noise using high-pass filter
            noise_map = self._extract_noise(img_array)
            
            # Calculate statistics
            noise_level = float(np.std(noise_map))
            
            # Check uniformity across regions
            uniformity, inconsistent = self._check_uniformity(noise_map)
            
            # Assess likelihood
            if inconsistent > 5 or uniformity < 0.5:
                likelihood = "HIGH"
            elif inconsistent > 2 or uniformity < 0.7:
                likelihood = "MEDIUM"
            else:
                likelihood = "LOW"
            
            notes = []
            if inconsistent > 0:
                notes.append(f"Found {inconsistent} regions with inconsistent noise")
            if uniformity < 0.7:
                notes.append("Noise pattern is not uniform across the image")
            if not notes:
                notes.append("Noise patterns appear consistent")
            
            return NoiseAnalysisResult(
                performed=True,
                noise_level=noise_level,
                noise_uniformity=uniformity,
                inconsistent_regions=inconsistent,
                manipulation_likelihood=likelihood,
                notes=notes
            )
            
        except Exception as e:
            return NoiseAnalysisResult(
                performed=False,
                noise_level=0,
                noise_uniformity=0,
                inconsistent_regions=0,
                manipulation_likelihood="UNKNOWN",
                notes=[f"Noise analysis failed: {str(e)}"]
            )
    
    def _extract_noise(self, img_array: Any) -> Any:
        """Extract noise from image using high-pass filter."""
        # Simple high-pass: original - blurred
        from scipy import ndimage
        
        blurred = ndimage.gaussian_filter(img_array, sigma=2)
        noise = img_array - blurred
        
        return noise
    
    def _check_uniformity(
        self,
        noise_map: Any,
        grid_size: int = 64
    ) -> Tuple[float, int]:
        """
        Check noise uniformity across image regions.
        
        Returns:
            Tuple of (uniformity_score, inconsistent_region_count)
        """
        if np is None:
            return 1.0, 0
        
        h, w = noise_map.shape[:2]
        region_stds = []
        
        for y in range(0, h - grid_size, grid_size):
            for x in range(0, w - grid_size, grid_size):
                region = noise_map[y:y+grid_size, x:x+grid_size]
                region_stds.append(np.std(region))
        
        if not region_stds:
            return 1.0, 0
        
        mean_std = np.mean(region_stds)
        std_of_stds = np.std(region_stds)
        
        # Uniformity score: how similar are the noise levels
        if mean_std > 0:
            uniformity = 1.0 - min(1.0, std_of_stds / mean_std)
        else:
            uniformity = 1.0
        
        # Count inconsistent regions (outliers)
        threshold = mean_std + 2 * std_of_stds
        inconsistent = sum(1 for s in region_stds if s > threshold)
        
        return float(uniformity), inconsistent


# ─────────────────────────────────────────────────────────────────────────────
# Convenience Functions
# ─────────────────────────────────────────────────────────────────────────────

def perform_ela(image_path: str | Path, quality: int = 90) -> ELAResult:
    """
    Convenience function to perform ELA analysis.
    
    Args:
        image_path: Path to image file
        quality: JPEG quality for re-compression
        
    Returns:
        ELAResult with findings
    """
    analyzer = ELAAnalyzer(quality=quality)
    return analyzer.analyze(image_path)


def analyze_noise(image_path: str | Path) -> NoiseAnalysisResult:
    """
    Convenience function for noise analysis.
    
    Args:
        image_path: Path to image file
        
    Returns:
        NoiseAnalysisResult with findings
    """
    analyzer = NoiseAnalyzer()
    return analyzer.analyze(image_path)


# ─────────────────────────────────────────────────────────────────────────────
# Module Test
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python ela_analyzer.py <image_path>")
        sys.exit(1)
    
    image_path = sys.argv[1]
    
    print("=" * 60)
    print("CyberHound ELA Analysis")
    print("=" * 60)
    
    # ELA
    print("\nPerforming Error Level Analysis...")
    ela_result = perform_ela(image_path)
    
    if ela_result.performed:
        print(f"Max Difference: {ela_result.max_difference:.2f}")
        print(f"Mean Difference: {ela_result.mean_difference:.2f}")
        print(f"Suspicious Regions: {ela_result.suspicious_regions}")
        print(f"Manipulation Likelihood: {ela_result.manipulation_likelihood}")
        print("\nNotes:")
        for note in ela_result.notes:
            print(f"  - {note}")
    else:
        print("ELA analysis could not be performed")
        for note in ela_result.notes:
            print(f"  - {note}")
    
    # Noise
    print("\nPerforming Noise Analysis...")
    noise_result = analyze_noise(image_path)
    
    if noise_result.performed:
        print(f"Noise Level: {noise_result.noise_level:.2f}")
        print(f"Uniformity: {noise_result.noise_uniformity:.2f}")
        print(f"Inconsistent Regions: {noise_result.inconsistent_regions}")
        print(f"Manipulation Likelihood: {noise_result.manipulation_likelihood}")
    else:
        print("Noise analysis could not be performed")
