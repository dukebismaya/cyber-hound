"""
CyberHound Thumbnail Forensics Module
Extracts and compares embedded thumbnails with main image.
"""

import io
import base64
from pathlib import Path
from typing import Any, Optional, Tuple
from dataclasses import dataclass

# Optional dependencies with proper handling
HAS_PIL = False
HAS_NUMPY = False
HAS_EXIFREAD = False

try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    Image = None  # type: ignore

try:
    import exifread
    HAS_EXIFREAD = True
except ImportError:
    exifread = None  # type: ignore

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    np = None  # type: ignore


# ─────────────────────────────────────────────────────────────────────────────
# Data Classes
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ThumbnailInfo:
    """Information about an embedded thumbnail."""
    exists: bool
    width: Optional[int]
    height: Optional[int]
    format: Optional[str]
    size_bytes: Optional[int]
    thumbnail_base64: Optional[str]  # For display


@dataclass
class ThumbnailComparisonResult:
    """Result of thumbnail vs main image comparison."""
    thumbnail_found: bool
    comparison_performed: bool
    thumbnail_info: Optional[ThumbnailInfo]
    
    # Comparison metrics
    structural_similarity: Optional[float]  # 0-1, higher = more similar
    color_difference: Optional[float]       # Lower = more similar
    aspect_ratio_match: bool
    orientation_match: bool
    
    # Findings
    is_suspicious: bool
    suspicion_level: str  # "NONE", "LOW", "MEDIUM", "HIGH"
    findings: list[str]


# ─────────────────────────────────────────────────────────────────────────────
# Thumbnail Forensics Class
# ─────────────────────────────────────────────────────────────────────────────

class ThumbnailForensics:
    """
    Analyzes embedded thumbnails for tampering detection.
    
    EXIF thumbnails are created at the time of original capture.
    If an image is edited, the main image changes but the thumbnail
    often remains unchanged, creating a mismatch that reveals tampering.
    
    This is a powerful forensic technique because many editors don't
    update the embedded thumbnail when modifying an image.
    """
    
    def __init__(self):
        """Initialize thumbnail forensics analyzer."""
        pass
    
    def analyze(self, image_path: str | Path) -> ThumbnailComparisonResult:
        """
        Extract thumbnail and compare with main image.
        
        Args:
            image_path: Path to image file
            
        Returns:
            ThumbnailComparisonResult with analysis findings
        """
        if not HAS_PIL or Image is None:
            return ThumbnailComparisonResult(
                thumbnail_found=False,
                comparison_performed=False,
                thumbnail_info=None,
                structural_similarity=None,
                color_difference=None,
                aspect_ratio_match=True,
                orientation_match=True,
                is_suspicious=False,
                suspicion_level="NONE",
                findings=["PIL not available for thumbnail analysis"]
            )
        
        try:
            # Extract thumbnail
            thumbnail_info, thumb_image = self._extract_thumbnail(image_path)
            
            if not thumbnail_info.exists or thumb_image is None:
                return ThumbnailComparisonResult(
                    thumbnail_found=False,
                    comparison_performed=False,
                    thumbnail_info=thumbnail_info,
                    structural_similarity=None,
                    color_difference=None,
                    aspect_ratio_match=True,
                    orientation_match=True,
                    is_suspicious=False,
                    suspicion_level="NONE",
                    findings=["No embedded thumbnail found"]
                )
            
            # Load main image - Image is guaranteed to be available here
            main_image = Image.open(image_path).convert('RGB')
            
            # Perform comparison
            return self._compare_images(main_image, thumb_image, thumbnail_info)
            
        except Exception as e:
            return ThumbnailComparisonResult(
                thumbnail_found=False,
                comparison_performed=False,
                thumbnail_info=None,
                structural_similarity=None,
                color_difference=None,
                aspect_ratio_match=True,
                orientation_match=True,
                is_suspicious=False,
                suspicion_level="NONE",
                findings=[f"Thumbnail analysis failed: {str(e)}"]
            )
    
    def _extract_thumbnail(self, image_path: str | Path) -> Tuple[ThumbnailInfo, Any]:
        """
        Extract embedded EXIF thumbnail from image.
        
        Returns:
            Tuple of (ThumbnailInfo, PIL Image or None)
        """
        image_path = Path(image_path)
        
        if not HAS_EXIFREAD or exifread is None or Image is None:
            return ThumbnailInfo(
                exists=False,
                width=None,
                height=None,
                format=None,
                size_bytes=None,
                thumbnail_base64=None
            ), None
        
        try:
            # Method 1: Use exifread to get raw thumbnail
            with open(image_path, 'rb') as f:
                tags = exifread.process_file(f, details=True)
            
            # Check for JPEG thumbnail in EXIF
            thumb_data = None
            
            if 'JPEGThumbnail' in tags:
                thumb_data = tags['JPEGThumbnail']
            elif 'TIFFThumbnail' in tags:
                thumb_data = tags['TIFFThumbnail']
            
            if thumb_data:
                # Convert to PIL Image
                thumb_buffer = io.BytesIO(thumb_data)
                thumb_image = Image.open(thumb_buffer).convert('RGB')
                
                # Encode for display
                display_buffer = io.BytesIO()
                thumb_image.save(display_buffer, format='PNG')
                thumb_base64 = base64.b64encode(display_buffer.getvalue()).decode('utf-8')
                
                info = ThumbnailInfo(
                    exists=True,
                    width=thumb_image.width,
                    height=thumb_image.height,
                    format='JPEG',
                    size_bytes=len(thumb_data),
                    thumbnail_base64=thumb_base64
                )
                
                return info, thumb_image
            
            # Method 2: Check PIL EXIF for thumbnail
            with Image.open(image_path) as img:
                if hasattr(img, '_getexif'):
                    exif_func = getattr(img, '_getexif', None)
                    exif = exif_func() if exif_func else None
                    # Tag 513 is JPEGInterchangeFormat (thumbnail offset)
                    if exif and 513 in exif:
                        # Thumbnail exists but may need different extraction
                        pass
            
            return ThumbnailInfo(
                exists=False,
                width=None,
                height=None,
                format=None,
                size_bytes=None,
                thumbnail_base64=None
            ), None
            
        except Exception:
            return ThumbnailInfo(
                exists=False,
                width=None,
                height=None,
                format=None,
                size_bytes=None,
                thumbnail_base64=None
            ), None
    
    def _compare_images(
        self,
        main_image: Any,
        thumbnail: Any,
        thumb_info: ThumbnailInfo
    ) -> ThumbnailComparisonResult:
        """
        Compare main image with thumbnail.
        
        Args:
            main_image: Full-size image
            thumbnail: Extracted thumbnail
            thumb_info: Thumbnail metadata
            
        Returns:
            Comparison result with findings
        """
        if Image is None:
            return ThumbnailComparisonResult(
                thumbnail_found=True,
                comparison_performed=False,
                thumbnail_info=thumb_info,
                structural_similarity=None,
                color_difference=None,
                aspect_ratio_match=True,
                orientation_match=True,
                is_suspicious=False,
                suspicion_level="NONE",
                findings=["PIL not available for comparison"]
            )
        
        findings = []
        suspicion_score = 0
        
        # Check aspect ratio
        main_ratio = main_image.width / main_image.height
        thumb_ratio = thumbnail.width / thumbnail.height
        aspect_ratio_match = abs(main_ratio - thumb_ratio) < 0.1
        
        if not aspect_ratio_match:
            findings.append(f"Aspect ratio mismatch: main={main_ratio:.2f}, thumb={thumb_ratio:.2f}")
            suspicion_score += 40
        
        # Resize main image to thumbnail size for comparison
        main_resized = main_image.resize(
            (thumbnail.width, thumbnail.height),
            Image.Resampling.LANCZOS
        )
        
        # Calculate structural similarity and color difference
        if HAS_NUMPY and np is not None:
            structural_similarity = self._calculate_ssim(main_resized, thumbnail)
            color_difference = self._calculate_color_diff(main_resized, thumbnail)
            
            # Check for significant differences
            if structural_similarity < 0.8:
                findings.append(f"Low structural similarity ({structural_similarity:.2f})")
                suspicion_score += 30
            elif structural_similarity < 0.9:
                findings.append(f"Moderate structural difference ({structural_similarity:.2f})")
                suspicion_score += 15
            
            if color_difference > 30:
                findings.append(f"High color difference detected ({color_difference:.1f})")
                suspicion_score += 25
            elif color_difference > 15:
                findings.append(f"Moderate color difference ({color_difference:.1f})")
                suspicion_score += 10
        else:
            structural_similarity = None
            color_difference = None
            findings.append("NumPy not available for detailed comparison")
        
        # Determine orientation match (simplified)
        orientation_match = True  # Would need EXIF orientation tag comparison
        
        # Determine suspicion level
        if suspicion_score >= 50:
            suspicion_level = "HIGH"
            is_suspicious = True
        elif suspicion_score >= 25:
            suspicion_level = "MEDIUM"
            is_suspicious = True
        elif suspicion_score > 0:
            suspicion_level = "LOW"
            is_suspicious = True
        else:
            suspicion_level = "NONE"
            is_suspicious = False
            findings.append("Thumbnail matches main image content")
        
        return ThumbnailComparisonResult(
            thumbnail_found=True,
            comparison_performed=True,
            thumbnail_info=thumb_info,
            structural_similarity=structural_similarity,
            color_difference=color_difference,
            aspect_ratio_match=aspect_ratio_match,
            orientation_match=orientation_match,
            is_suspicious=is_suspicious,
            suspicion_level=suspicion_level,
            findings=findings
        )
    
    def _calculate_ssim(self, img1: Any, img2: Any) -> float:
        """
        Calculate Structural Similarity Index (simplified).
        
        SSIM measures the perceptual similarity between two images.
        Returns value between 0 and 1, where 1 means identical.
        """
        if np is None:
            return 0.0
        
        arr1 = np.array(img1, dtype=np.float32)
        arr2 = np.array(img2, dtype=np.float32)
        
        # Convert to grayscale for comparison
        if len(arr1.shape) == 3:
            arr1 = np.mean(arr1, axis=2)
        if len(arr2.shape) == 3:
            arr2 = np.mean(arr2, axis=2)
        
        # Constants for stability
        C1 = (0.01 * 255) ** 2
        C2 = (0.03 * 255) ** 2
        
        # Means
        mu1 = np.mean(arr1)
        mu2 = np.mean(arr2)
        
        # Variances and covariance
        var1 = np.var(arr1)
        var2 = np.var(arr2)
        cov = np.mean((arr1 - mu1) * (arr2 - mu2))
        
        # SSIM formula
        numerator = (2 * mu1 * mu2 + C1) * (2 * cov + C2)
        denominator = (mu1**2 + mu2**2 + C1) * (var1 + var2 + C2)
        
        ssim = numerator / denominator
        return float(np.clip(ssim, 0, 1))
    
    def _calculate_color_diff(self, img1: Any, img2: Any) -> float:
        """
        Calculate average color difference between images.
        
        Returns mean absolute difference across all pixels and channels.
        """
        if np is None:
            return 0.0
        
        arr1 = np.array(img1, dtype=np.float32)
        arr2 = np.array(img2, dtype=np.float32)
        
        diff = np.abs(arr1 - arr2)
        return float(np.mean(diff))


# ─────────────────────────────────────────────────────────────────────────────
# Convenience Function
# ─────────────────────────────────────────────────────────────────────────────

def analyze_thumbnail(image_path: str | Path) -> ThumbnailComparisonResult:
    """
    Convenience function for thumbnail forensics.
    
    Args:
        image_path: Path to image file
        
    Returns:
        ThumbnailComparisonResult with findings
    """
    analyzer = ThumbnailForensics()
    return analyzer.analyze(image_path)


# ─────────────────────────────────────────────────────────────────────────────
# Module Test
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python thumbnail_forensics.py <image_path>")
        sys.exit(1)
    
    image_path = sys.argv[1]
    
    print("=" * 60)
    print("CyberHound Thumbnail Forensics")
    print("=" * 60)
    
    result = analyze_thumbnail(image_path)
    
    print(f"\nThumbnail Found: {result.thumbnail_found}")
    
    if result.thumbnail_info and result.thumbnail_info.exists:
        print(f"Thumbnail Size: {result.thumbnail_info.width}x{result.thumbnail_info.height}")
        print(f"Thumbnail Bytes: {result.thumbnail_info.size_bytes}")
    
    print(f"\nComparison Performed: {result.comparison_performed}")
    
    if result.structural_similarity is not None:
        print(f"Structural Similarity: {result.structural_similarity:.3f}")
    if result.color_difference is not None:
        print(f"Color Difference: {result.color_difference:.2f}")
    
    print(f"\nAspect Ratio Match: {result.aspect_ratio_match}")
    print(f"Is Suspicious: {result.is_suspicious}")
    print(f"Suspicion Level: {result.suspicion_level}")
    
    print("\nFindings:")
    for finding in result.findings:
        print(f"  - {finding}")
