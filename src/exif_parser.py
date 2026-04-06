"""
CyberHound EXIF Parser Module
Extracts and parses metadata from image files using exifread and Pillow.
"""

from typing import Any, Optional
from pathlib import Path

import exifread
from PIL import Image


class EXIFParser:
    """
    Parses EXIF metadata from image files.
    
    Extracts basic image info, camera metadata, timestamps,
    software signatures, and GPS coordinates.
    """
    
    def __init__(self, file_path: str | Path):
        """
        Initialize the parser with an image file path.
        
        Args:
            file_path: Path to the image file.
        """
        self.file_path = Path(file_path)
        self._raw_exif: dict[str, Any] = {}
        self._pil_image: Optional[Image.Image] = None
    
    def parse(self) -> dict[str, Any]:
        """
        Extract all metadata from the image file.
        
        Returns:
            Dictionary containing basic info and EXIF data.
            
        Raises:
            FileNotFoundError: If the image file doesn't exist.
            ValueError: If the file is not a valid image.
        """
        if not self.file_path.exists():
            raise FileNotFoundError(f"Image file not found: {self.file_path}")
        
        result = {
            "file_info": self._extract_file_info(),
            "basic_info": self._extract_basic_info(),
            "exif_data": self._extract_exif_data(),
            "gps_data": self._extract_gps_data(),
            "has_exif": False,
            "errors": []
        }
        
        # Check if any EXIF data was found
        result["has_exif"] = bool(self._raw_exif)
        
        return result
    
    def _extract_file_info(self) -> dict[str, Any]:
        """Extract basic file system information."""
        stat = self.file_path.stat()
        return {
            "filename": self.file_path.name,
            "file_size_bytes": stat.st_size,
            "file_extension": self.file_path.suffix.lower(),
        }
    
    def _extract_basic_info(self) -> dict[str, Any]:
        """Extract basic image properties using Pillow."""
        try:
            self._pil_image = Image.open(self.file_path)
            return {
                "width": self._pil_image.width,
                "height": self._pil_image.height,
                "format": self._pil_image.format,
                "mode": self._pil_image.mode,
                "dimensions": f"{self._pil_image.width}x{self._pil_image.height}",
            }
        except Exception as e:
            raise ValueError(f"Failed to open image: {e}")
    
    def _extract_exif_data(self) -> dict[str, Any]:
        """Extract EXIF metadata using exifread."""
        exif_data = {
            "camera_make": None,
            "camera_model": None,
            "datetime_original": None,
            "datetime_digitized": None,
            "software": None,
            "orientation": None,
            "exposure_time": None,
            "f_number": None,
            "iso_speed": None,
            "focal_length": None,
        }
        
        try:
            with open(self.file_path, "rb") as f:
                self._raw_exif = exifread.process_file(f, details=True)
            
            if not self._raw_exif:
                return exif_data
            
            # Map EXIF tags to our standardized keys
            tag_mapping = {
                "camera_make": ["Image Make", "EXIF Make"],
                "camera_model": ["Image Model", "EXIF Model"],
                "datetime_original": ["EXIF DateTimeOriginal", "Image DateTime"],
                "datetime_digitized": ["EXIF DateTimeDigitized"],
                "software": ["Image Software", "EXIF Software"],
                "orientation": ["Image Orientation"],
                "exposure_time": ["EXIF ExposureTime"],
                "f_number": ["EXIF FNumber"],
                "iso_speed": ["EXIF ISOSpeedRatings"],
                "focal_length": ["EXIF FocalLength"],
            }
            
            for key, tags in tag_mapping.items():
                for tag in tags:
                    if tag in self._raw_exif:
                        value: Any = str(self._raw_exif[tag])
                        exif_data[key] = value
                        break
            
        except Exception:
            # No EXIF data or error reading - return empty structure
            pass
        
        return exif_data
    
    def _extract_gps_data(self) -> dict[str, Any]:
        """
        Extract and convert GPS coordinates to decimal format.
        
        GPS coordinates in EXIF are stored as degrees, minutes, seconds (DMS).
        This method converts them to decimal degrees.
        """
        gps_data: dict[str, Any] = {
            "latitude": None,
            "longitude": None,
            "altitude": None,
            "latitude_ref": None,
            "longitude_ref": None,
            "coordinates_decimal": None,
        }
        
        if not self._raw_exif:
            return gps_data
        
        try:
            # Extract GPS tags
            lat = self._raw_exif.get("GPS GPSLatitude")
            lat_ref = self._raw_exif.get("GPS GPSLatitudeRef")
            lon = self._raw_exif.get("GPS GPSLongitude")
            lon_ref = self._raw_exif.get("GPS GPSLongitudeRef")
            alt = self._raw_exif.get("GPS GPSAltitude")
            
            if lat and lon:
                gps_data["latitude_ref"] = str(lat_ref) if lat_ref else None
                gps_data["longitude_ref"] = str(lon_ref) if lon_ref else None
                
                # Convert to decimal
                lat_decimal = self._dms_to_decimal(lat.values)
                lon_decimal = self._dms_to_decimal(lon.values)
                
                # Apply direction (S and W are negative)
                if lat_ref and str(lat_ref) == "S":
                    lat_decimal = -lat_decimal
                if lon_ref and str(lon_ref) == "W":
                    lon_decimal = -lon_decimal
                
                gps_data["latitude"] = round(lat_decimal, 6)
                gps_data["longitude"] = round(lon_decimal, 6)
                gps_data["coordinates_decimal"] = f"{gps_data['latitude']}, {gps_data['longitude']}"
            
            if alt:
                gps_data["altitude"] = float(alt.values[0])
                
        except Exception:
            # GPS parsing failed - return empty structure
            pass
        
        return gps_data
    
    @staticmethod
    def _dms_to_decimal(dms_values: list) -> float:
        """
        Convert degrees, minutes, seconds to decimal degrees.
        
        Args:
            dms_values: List of [degrees, minutes, seconds] as Ratio objects.
            
        Returns:
            Decimal degrees as a float.
        """
        degrees = float(dms_values[0])
        minutes = float(dms_values[1])
        seconds = float(dms_values[2])
        
        return degrees + (minutes / 60.0) + (seconds / 3600.0)
    
    def get_raw_exif(self) -> dict[str, Any]:
        """
        Get the raw EXIF data dictionary.
        
        Returns:
            Raw exifread output dictionary.
        """
        if not self._raw_exif:
            with open(self.file_path, "rb") as f:
                self._raw_exif = exifread.process_file(f, details=True)
        
        # Convert to string values for serialization
        return {str(k): str(v) for k, v in self._raw_exif.items()}


def parse_exif(file_path: str | Path) -> dict[str, Any]:
    """
    Convenience function to parse EXIF data from an image.
    
    Args:
        file_path: Path to the image file.
        
    Returns:
        Dictionary containing all extracted metadata.
        
    Example:
        >>> data = parse_exif("photo.jpg")
        >>> print(data["exif_data"]["camera_make"])
        'Apple'
        >>> print(data["gps_data"]["coordinates_decimal"])
        '37.7749, -122.4194'
    """
    parser = EXIFParser(file_path)
    return parser.parse()


# Module test
if __name__ == "__main__":
    import sys
    import json
    
    if len(sys.argv) < 2:
        print("Usage: python exif_parser.py <image_path>")
        sys.exit(1)
    
    image_path = sys.argv[1]
    
    try:
        result = parse_exif(image_path)
        print(json.dumps(result, indent=2, default=str))
    except FileNotFoundError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)
