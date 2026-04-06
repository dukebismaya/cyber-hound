/**
 * Project Bismaya - Distributed Spatial Sensing System
 * Advanced Echolocation Network Visualization
 * 
 * This system simulates a realistic sonar/echolocation network
 * that can analyze environments and detect spatial anomalies.
 */

// ==================== CONFIGURATION ====================
const CONFIG = {
    WAVE_SPEED: 280,           // pixels per second
    ECHO_SPEED: 320,           // echo returns slightly faster (realistic)
    SOUND_SPEED: 343,          // m/s (speed of sound in air at 20°C)
    SCALE_FACTOR: 0.1,         // 1 pixel = 0.1 meters
    TARGET_COLOR: '#ff0055',
    PHONE_COLOR: '#00ffcc',
    ECHO_COLOR: '#ff0055',
    ENVIRONMENT_COLOR: '#00aaff',
    WALL_COLOR: 'rgba(0, 170, 255, 0.6)',
    MAX_REFLECTIONS: 3,
    DETECTION_THRESHOLD: 0.85,
    ANALYSIS_DELAY: 500,       // ms delay for analysis steps
};

// ==================== DOM ELEMENTS ====================
const canvas = document.getElementById('radarCanvas');
const ctx = canvas.getContext('2d');
const scanBtn = document.getElementById('scanBtn');
const analyzeBtn = document.getElementById('analyzeBtn');
const clearBtn = document.getElementById('clearBtn');
const resetBtn = document.getElementById('resetBtn');
const logsContainer = document.getElementById('logs');
const statusDot = document.getElementById('statusDot');
const statusText = document.getElementById('statusText');
const targetCoordsDisplay = document.getElementById('targetCoords');
const nodeListContainer = document.getElementById('nodeList');
const envTypeDisplay = document.getElementById('envType');
const envSizeDisplay = document.getElementById('envSize');
const envNodesDisplay = document.getElementById('envNodes');
const envAccuracyDisplay = document.getElementById('envAccuracy');
const statDistance = document.getElementById('statDistance');
const statTime = document.getElementById('statTime');
const statAccuracy = document.getElementById('statAccuracy');
const statSignal = document.getElementById('statSignal');

// ==================== STATE ====================
let width, height;
let phones = [];
let target = { x: 0, y: 0, radius: 18, isDragging: false };
let animationState = 'idle'; // idle, emitting, echoing, analyzing, locked
let waves = [];
let echos = [];
let detectedWalls = [];
let environmentData = {
    type: 'UNKNOWN',
    dimensions: { width: 0, height: 0 },
    objects: [],
    confidence: 0
};
let time = 0;
let lastTimestamp = 0;
let scanStartTime = 0;
let analysisResults = [];

// ==================== UTILITY FUNCTIONS ====================

function addLog(message, type = 'normal') {
    const el = document.createElement('div');
    el.className = `log-entry ${type}`;
    const timeStr = new Date().toISOString().substring(11, 23);
    el.innerHTML = `<span class="log-time">[${timeStr}]</span> ${message}`;
    logsContainer.appendChild(el);
    logsContainer.scrollTop = logsContainer.scrollHeight;
    
    // Keep log size manageable
    while (logsContainer.children.length > 50) {
        logsContainer.removeChild(logsContainer.firstChild);
    }
}

function updateStatus(status, text) {
    statusDot.className = `status-dot ${status}`;
    statusText.textContent = text;
}

function updateStats() {
    if (animationState === 'locked' && analysisResults.length > 0) {
        const avgDist = analysisResults.reduce((a, b) => a + b.distance, 0) / analysisResults.length;
        const avgTime = analysisResults.reduce((a, b) => a + b.time, 0) / analysisResults.length;
        const accuracy = calculateAccuracy();
        const signal = calculateSignalStrength();
        
        statDistance.textContent = `${avgDist.toFixed(1)}m`;
        statTime.textContent = `${avgTime.toFixed(1)}ms`;
        statAccuracy.textContent = `${(accuracy * 100).toFixed(1)}%`;
        statSignal.textContent = `${(signal * 100).toFixed(0)}%`;
    }
}

function calculateAccuracy() {
    if (analysisResults.length < 2) return 0.5;
    const variance = analysisResults.reduce((sum, r) => {
        return sum + Math.pow(r.distance - analysisResults[0].distance, 2);
    }, 0) / analysisResults.length;
    return Math.max(0, 1 - (variance / 1000));
}

function calculateSignalStrength() {
    const avgDist = analysisResults.reduce((a, b) => a + b.distance, 0) / analysisResults.length;
    return Math.max(0.1, 1 - (avgDist / 1000));
}

function pixelsToMeters(pixels) {
    return pixels * CONFIG.SCALE_FACTOR;
}

function calculateTravelTime(distance) {
    const meters = pixelsToMeters(distance);
    return (meters / CONFIG.SOUND_SPEED) * 1000; // in milliseconds
}

// ==================== ENVIRONMENT ANALYSIS ====================

function analyzeEnvironment() {
    if (animationState !== 'idle' && animationState !== 'locked') return;
    
    animationState = 'analyzing';
    updateStatus('scanning', 'ANALYZING ENVIRONMENT');
    addLog('Initiating environment analysis protocol...', 'highlight');
    
    // Simulate environment detection based on canvas boundaries and node positions
    setTimeout(() => {
        const aspectRatio = width / height;
        let detectedType = 'OPEN AREA';
        
        // Analyze based on canvas aspect ratio and size
        if (aspectRatio > 1.5) {
            detectedType = 'CORRIDOR / HALLWAY';
        } else if (aspectRatio < 0.7) {
            detectedType = 'VERTICAL SHAFT';
        } else if (width < 600 && height < 400) {
            detectedType = 'SMALL ROOM';
        } else if (width > 1000 || height > 700) {
            detectedType = 'LARGE CHAMBER';
        } else {
            detectedType = 'STANDARD ROOM';
        }
        
        environmentData = {
            type: detectedType,
            dimensions: {
                width: pixelsToMeters(width).toFixed(1),
                height: pixelsToMeters(height).toFixed(1)
            },
            objects: detectEnvironmentObjects(),
            confidence: (0.75 + Math.random() * 0.2).toFixed(2)
        };
        
        // Generate virtual walls based on detected environment
        generateVirtualWalls();
        
        envTypeDisplay.textContent = environmentData.type;
        envSizeDisplay.textContent = `${environmentData.dimensions.width}m × ${environmentData.dimensions.height}m`;
        envNodesDisplay.textContent = phones.length;
        envAccuracyDisplay.textContent = `${(environmentData.confidence * 100).toFixed(0)}%`;
        
        addLog(`Environment Type: ${detectedType}`, 'info');
        addLog(`Dimensions: ${environmentData.dimensions.width}m × ${environmentData.dimensions.height}m`, 'info');
        addLog(`Detection Confidence: ${(environmentData.confidence * 100).toFixed(0)}%`, 'success');
        addLog(`Detected ${environmentData.objects.length} structural elements`, 'info');
        
        animationState = 'idle';
        updateStatus('', 'ANALYSIS COMPLETE');
        
    }, CONFIG.ANALYSIS_DELAY * 3);
}

function detectEnvironmentObjects() {
    const objects = [];
    
    // Detect corners as potential structural elements
    const cornerPadding = 80;
    const corners = [
        { type: 'CORNER', position: 'NW', x: cornerPadding, y: cornerPadding },
        { type: 'CORNER', position: 'NE', x: width - cornerPadding, y: cornerPadding },
        { type: 'CORNER', position: 'SW', x: cornerPadding, y: height - cornerPadding },
        { type: 'CORNER', position: 'SE', x: width - cornerPadding, y: height - cornerPadding }
    ];
    
    objects.push(...corners);
    
    // Add walls
    objects.push({ type: 'WALL', position: 'NORTH', x1: 0, y1: 0, x2: width, y2: 0 });
    objects.push({ type: 'WALL', position: 'SOUTH', x1: 0, y1: height, x2: width, y2: height });
    objects.push({ type: 'WALL', position: 'WEST', x1: 0, y1: 0, x2: 0, y2: height });
    objects.push({ type: 'WALL', position: 'EAST', x1: width, y1: 0, x2: width, y2: height });
    
    return objects;
}

function generateVirtualWalls() {
    detectedWalls = [
        { x1: 0, y1: 0, x2: width, y2: 0, detected: false },      // Top
        { x1: width, y1: 0, x2: width, y2: height, detected: false }, // Right
        { x1: 0, y1: height, x2: width, y2: height, detected: false }, // Bottom
        { x1: 0, y1: 0, x2: 0, y2: height, detected: false }       // Left
    ];
}

// ==================== NODE LIST UPDATE ====================

function updateNodeList() {
    nodeListContainer.innerHTML = '';
    
    phones.forEach((phone, index) => {
        const dist = Math.hypot(target.x - phone.x, target.y - phone.y);
        const distMeters = pixelsToMeters(dist).toFixed(1);
        
        const nodeEl = document.createElement('div');
        nodeEl.className = `node-item ${animationState === 'locked' ? 'active' : ''}`;
        nodeEl.innerHTML = `
            <div class="node-info">
                <div class="node-icon"></div>
                <span class="node-name">NODE ${phone.id}</span>
            </div>
            <span class="node-distance">${distMeters}m</span>
        `;
        nodeListContainer.appendChild(nodeEl);
    });
}

// ==================== CANVAS SETUP ====================

function resizeCanvas() {
    const rect = canvas.parentElement.getBoundingClientRect();
    canvas.width = rect.width;
    canvas.height = rect.height;
    width = canvas.width;
    height = canvas.height;
    
    // Setup phone positions (perimeter nodes with intelligent placement)
    const padding = Math.min(100, Math.min(width, height) * 0.15);
    phones = [
        { id: 'ALPHA', x: padding, y: padding, angle: Math.PI / 4 },
        { id: 'BETA', x: width - padding, y: padding, angle: 3 * Math.PI / 4 },
        { id: 'GAMMA', x: width - padding, y: height - padding, angle: 5 * Math.PI / 4 },
        { id: 'DELTA', x: padding, y: height - padding, angle: 7 * Math.PI / 4 }
    ];
    
    // Add center node for better triangulation in larger spaces
    if (width > 800 && height > 500) {
        phones.push({ id: 'EPSILON', x: width / 2, y: height / 2, angle: 0 });
    }
    
    // Set target initial position
    if (target.x === 0 || target.x > width || target.y > height) {
        target.x = width / 2 + 80;
        target.y = height / 2 - 50;
    }
    
    updateNodeList();
    generateVirtualWalls();
}

window.addEventListener('resize', () => {
    resizeCanvas();
    updateNodeList();
});

resizeCanvas();

// ==================== MOUSE/TOUCH HANDLING ====================

function getMousePos(evt) {
    const rect = canvas.getBoundingClientRect();
    const clientX = evt.clientX || (evt.touches && evt.touches[0].clientX);
    const clientY = evt.clientY || (evt.touches && evt.touches[0].clientY);
    return {
        x: clientX - rect.left,
        y: clientY - rect.top
    };
}

function handlePointerDown(evt) {
    const pos = getMousePos(evt);
    const dist = Math.hypot(pos.x - target.x, pos.y - target.y);
    if (dist < target.radius * 2.5) {
        target.isDragging = true;
        canvas.style.cursor = 'grabbing';
        if (animationState !== 'idle') {
            resetScan();
            addLog('Target repositioned. Scan sequence reset.', 'highlight');
        }
    }
}

function handlePointerMove(evt) {
    const pos = getMousePos(evt);
    
    // Update cursor based on hover
    if (!target.isDragging) {
        const dist = Math.hypot(pos.x - target.x, pos.y - target.y);
        canvas.style.cursor = dist < target.radius * 2.5 ? 'grab' : 'crosshair';
    }
    
    if (target.isDragging) {
        const padding = target.radius + 10;
        target.x = Math.max(padding, Math.min(width - padding, pos.x));
        target.y = Math.max(padding, Math.min(height - padding, pos.y));
        
        // Update coordinate display
        updateTargetCoordinates();
        updateNodeList();
    }
}

function handlePointerUp() {
    if (target.isDragging) {
        target.isDragging = false;
        canvas.style.cursor = 'crosshair';
    }
}

function updateTargetCoordinates() {
    const xMeters = pixelsToMeters(target.x).toFixed(2);
    const yMeters = pixelsToMeters(target.y).toFixed(2);
    targetCoordsDisplay.textContent = `[${xMeters}, ${yMeters}]`;
}

canvas.addEventListener('mousedown', handlePointerDown);
window.addEventListener('mousemove', handlePointerMove);
window.addEventListener('mouseup', handlePointerUp);
canvas.addEventListener('touchstart', handlePointerDown, { passive: true });
window.addEventListener('touchmove', handlePointerMove, { passive: true });
window.addEventListener('touchend', handlePointerUp);

// ==================== SCAN LOGIC ====================

function resetScan() {
    animationState = 'idle';
    waves = [];
    echos = [];
    analysisResults = [];
    scanBtn.textContent = 'INITIATE PING';
    scanBtn.classList.remove('scanning');
    updateStatus('', 'SYSTEM READY');
    
    // Reset stats
    statDistance.textContent = '--';
    statTime.textContent = '--';
    statAccuracy.textContent = '--';
    statSignal.textContent = '--';
}

function initiateScan() {
    if (animationState !== 'idle') {
        resetScan();
        return;
    }
    
    addLog('Executing BISMAYA Echolocation Protocol...', 'highlight');
    scanBtn.textContent = 'SCANNING...';
    scanBtn.classList.add('scanning');
    animationState = 'emitting';
    updateStatus('scanning', 'EMITTING SIGNALS');
    scanStartTime = performance.now();
    
    // Initialize waves from all sensor nodes
    waves = phones.map(p => ({
        phone: p,
        x: p.x,
        y: p.y,
        radius: 0,
        maxRadius: Math.hypot(target.x - p.x, target.y - p.y),
        triggered: false,
        opacity: 1
    }));
    
    echos = [];
    analysisResults = [];
    
    // Log node activation
    phones.forEach((p, i) => {
        setTimeout(() => {
            addLog(`Node ${p.id}: Signal emitted [${Math.round(p.x)}, ${Math.round(p.y)}]`, 'info');
        }, i * 100);
    });
}

function clearEnvironment() {
    detectedWalls.forEach(w => w.detected = false);
    environmentData = {
        type: 'UNKNOWN',
        dimensions: { width: 0, height: 0 },
        objects: [],
        confidence: 0
    };
    envTypeDisplay.textContent = 'UNKNOWN';
    envSizeDisplay.textContent = '--';
    envAccuracyDisplay.textContent = '--';
    addLog('Environment data cleared.', 'info');
}

// Event Listeners for buttons
scanBtn.addEventListener('click', initiateScan);
analyzeBtn.addEventListener('click', analyzeEnvironment);
clearBtn.addEventListener('click', clearEnvironment);
resetBtn.addEventListener('click', () => {
    resetScan();
    clearEnvironment();
    addLog('System reset complete.', 'success');
});

// ==================== DRAWING FUNCTIONS ====================

function drawBackground() {
    // Subtle radial gradient
    const gradient = ctx.createRadialGradient(width / 2, height / 2, 0, width / 2, height / 2, Math.max(width, height) * 0.7);
    gradient.addColorStop(0, 'rgba(0, 40, 35, 0.15)');
    gradient.addColorStop(1, 'transparent');
    ctx.fillStyle = gradient;
    ctx.fillRect(0, 0, width, height);
}

function drawSciFiGrid() {
    ctx.strokeStyle = 'rgba(0, 255, 204, 0.04)';
    ctx.lineWidth = 1;
    
    // Central crosshairs
    ctx.beginPath();
    ctx.moveTo(width / 2, 0);
    ctx.lineTo(width / 2, height);
    ctx.moveTo(0, height / 2);
    ctx.lineTo(width, height / 2);
    ctx.stroke();
    
    // Concentric background rings
    const maxRing = Math.max(width, height) * 0.8;
    for (let r = 100; r < maxRing; r += 150) {
        ctx.beginPath();
        ctx.arc(width / 2, height / 2, r, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(0, 255, 204, ${0.03 - (r / maxRing) * 0.02})`;
        ctx.stroke();
    }
    
    // Diagonal lines
    ctx.strokeStyle = 'rgba(0, 255, 204, 0.02)';
    ctx.beginPath();
    ctx.moveTo(0, 0);
    ctx.lineTo(width, height);
    ctx.moveTo(width, 0);
    ctx.lineTo(0, height);
    ctx.stroke();
}

function drawDetectedWalls() {
    detectedWalls.forEach(wall => {
        if (wall.detected) {
            ctx.beginPath();
            ctx.moveTo(wall.x1, wall.y1);
            ctx.lineTo(wall.x2, wall.y2);
            ctx.strokeStyle = CONFIG.WALL_COLOR;
            ctx.lineWidth = 3;
            ctx.shadowBlur = 10;
            ctx.shadowColor = CONFIG.ENVIRONMENT_COLOR;
            ctx.stroke();
            ctx.shadowBlur = 0;
        }
    });
}

function drawPhones() {
    phones.forEach((p, index) => {
        // Outer glow ring
        ctx.shadowBlur = 20;
        ctx.shadowColor = CONFIG.PHONE_COLOR;
        
        // Main node circle
        ctx.fillStyle = 'rgba(5, 10, 15, 0.9)';
        ctx.strokeStyle = CONFIG.PHONE_COLOR;
        ctx.lineWidth = 2;
        
        ctx.beginPath();
        ctx.arc(p.x, p.y, 10, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        
        // Decorative outer ring
        ctx.beginPath();
        ctx.arc(p.x, p.y, 18, 0, Math.PI * 2);
        ctx.setLineDash([4, 4]);
        ctx.strokeStyle = 'rgba(0, 255, 204, 0.5)';
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.setLineDash([]);
        
        // Rotating indicator
        const rotAngle = time * 2 + index * (Math.PI / 2);
        ctx.beginPath();
        ctx.arc(p.x, p.y, 25, rotAngle, rotAngle + 0.5);
        ctx.strokeStyle = 'rgba(0, 255, 204, 0.3)';
        ctx.lineWidth = 2;
        ctx.stroke();
        
        // Reset shadow
        ctx.shadowBlur = 0;
        
        // Label
        ctx.fillStyle = '#fff';
        ctx.font = 'bold 11px "Share Tech Mono"';
        ctx.textAlign = 'center';
        ctx.fillText(`NODE ${p.id}`, p.x, p.y - 32);
        
        // Coordinates (smaller)
        ctx.fillStyle = 'rgba(0, 255, 204, 0.6)';
        ctx.font = '9px "Share Tech Mono"';
        ctx.fillText(`[${Math.round(p.x)},${Math.round(p.y)}]`, p.x, p.y + 38);
    });
}

function drawTarget() {
    const pulseScale = 1 + Math.sin(time * 4) * 0.1;
    const currentRadius = target.radius * pulseScale;
    
    // Outer glow
    ctx.shadowBlur = target.isDragging ? 30 : 15;
    ctx.shadowColor = CONFIG.TARGET_COLOR;
    
    // Target fill
    ctx.fillStyle = target.isDragging ? 'rgba(255, 0, 85, 0.4)' : 'rgba(255, 0, 85, 0.2)';
    ctx.strokeStyle = CONFIG.TARGET_COLOR;
    ctx.lineWidth = 2;
    
    ctx.beginPath();
    ctx.arc(target.x, target.y, currentRadius, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
    
    // Inner crosshairs
    ctx.beginPath();
    ctx.moveTo(target.x - 8, target.y);
    ctx.lineTo(target.x + 8, target.y);
    ctx.moveTo(target.x, target.y - 8);
    ctx.lineTo(target.x, target.y + 8);
    ctx.lineWidth = 1.5;
    ctx.stroke();
    
    // Outer targeting brackets
    const bracketSize = 25;
    const gap = currentRadius + 5;
    ctx.lineWidth = 2;
    
    // Top-left bracket
    ctx.beginPath();
    ctx.moveTo(target.x - gap, target.y - gap + 8);
    ctx.lineTo(target.x - gap, target.y - gap);
    ctx.lineTo(target.x - gap + 8, target.y - gap);
    ctx.stroke();
    
    // Top-right bracket
    ctx.beginPath();
    ctx.moveTo(target.x + gap - 8, target.y - gap);
    ctx.lineTo(target.x + gap, target.y - gap);
    ctx.lineTo(target.x + gap, target.y - gap + 8);
    ctx.stroke();
    
    // Bottom-left bracket
    ctx.beginPath();
    ctx.moveTo(target.x - gap, target.y + gap - 8);
    ctx.lineTo(target.x - gap, target.y + gap);
    ctx.lineTo(target.x - gap + 8, target.y + gap);
    ctx.stroke();
    
    // Bottom-right bracket
    ctx.beginPath();
    ctx.moveTo(target.x + gap - 8, target.y + gap);
    ctx.lineTo(target.x + gap, target.y + gap);
    ctx.lineTo(target.x + gap, target.y + gap - 8);
    ctx.stroke();
    
    ctx.shadowBlur = 0;
    
    // Label
    ctx.fillStyle = CONFIG.TARGET_COLOR;
    ctx.font = 'bold 11px "Share Tech Mono"';
    ctx.textAlign = 'center';
    const label = target.isDragging ? '⟨ RELOCATING ⟩' : 'UNKNOWN SIGNAL';
    ctx.fillText(label, target.x, target.y - 40);
    
    // Distance indicator (when locked)
    if (animationState === 'locked') {
        ctx.fillStyle = '#fff';
        ctx.font = 'bold 12px "Orbitron"';
        ctx.fillText(`LOC: [${pixelsToMeters(target.x).toFixed(1)}, ${pixelsToMeters(target.y).toFixed(1)}]m`, target.x, target.y + 55);
    }
}

function drawWaves() {
    waves.forEach(w => {
        if (w.radius > 0 && w.radius < w.maxRadius * 1.5) {
            const progress = w.radius / w.maxRadius;
            const alpha = Math.max(0, 1 - progress * 0.8);
            
            // Main wave
            ctx.beginPath();
            ctx.arc(w.x, w.y, w.radius, 0, Math.PI * 2);
            ctx.strokeStyle = `rgba(0, 255, 204, ${alpha})`;
            ctx.lineWidth = 2;
            ctx.stroke();
            
            // Secondary wave (trailing)
            if (w.radius > 20) {
                ctx.beginPath();
                ctx.arc(w.x, w.y, w.radius - 15, 0, Math.PI * 2);
                ctx.strokeStyle = `rgba(0, 255, 204, ${alpha * 0.4})`;
                ctx.lineWidth = 1;
                ctx.stroke();
            }
        }
    });
}

function drawEchos() {
    echos.forEach(e => {
        if (e.radius > 0 && e.radius < e.maxRadius * 1.5) {
            const progress = e.radius / e.maxRadius;
            const alpha = Math.max(0, 1 - progress * 0.7);
            
            // Main echo wave
            ctx.beginPath();
            ctx.arc(e.x, e.y, e.radius, 0, Math.PI * 2);
            ctx.strokeStyle = `rgba(255, 0, 85, ${alpha})`;
            ctx.lineWidth = 2;
            ctx.stroke();
            
            // Inner echo
            if (e.radius > 15) {
                ctx.beginPath();
                ctx.arc(e.x, e.y, e.radius - 10, 0, Math.PI * 2);
                ctx.strokeStyle = `rgba(255, 0, 85, ${alpha * 0.3})`;
                ctx.lineWidth = 1;
                ctx.stroke();
            }
        }
    });
}

function drawTriangulationLines() {
    if (animationState === 'locked') {
        // Draw distance circles from each node
        waves.forEach(w => {
            ctx.beginPath();
            ctx.arc(w.x, w.y, w.maxRadius, 0, Math.PI * 2);
            ctx.strokeStyle = 'rgba(0, 255, 204, 0.25)';
            ctx.lineWidth = 1;
            ctx.setLineDash([8, 8]);
            ctx.stroke();
            ctx.setLineDash([]);
            
            // Draw line from node to target
            ctx.beginPath();
            ctx.moveTo(w.x, w.y);
            ctx.lineTo(target.x, target.y);
            ctx.strokeStyle = 'rgba(0, 255, 204, 0.15)';
            ctx.lineWidth = 1;
            ctx.stroke();
        });
        
        // Pulsing intersection marker
        const pulseSize = 6 + Math.sin(time * 8) * 3;
        ctx.shadowBlur = 25;
        ctx.shadowColor = '#fff';
        ctx.fillStyle = '#fff';
        ctx.beginPath();
        ctx.arc(target.x, target.y, pulseSize, 0, Math.PI * 2);
        ctx.fill();
        ctx.shadowBlur = 0;
    }
}

// ==================== MAIN ANIMATION LOOP ====================

function animate(timestamp) {
    const dt = (timestamp - lastTimestamp) / 1000 || 0;
    lastTimestamp = timestamp;
    time += dt;
    
    // Clear with fade trail
    ctx.globalCompositeOperation = 'source-over';
    ctx.fillStyle = 'rgba(5, 10, 15, 0.25)';
    ctx.fillRect(0, 0, width, height);
    
    ctx.globalCompositeOperation = 'screen';
    
    drawBackground();
    drawSciFiGrid();
    drawDetectedWalls();
    
    // Process animation states
    if (animationState === 'emitting') {
        let allTriggered = true;
        
        waves.forEach(w => {
            if (w.radius < w.maxRadius) {
                w.radius += CONFIG.WAVE_SPEED * dt;
                allTriggered = false;
            } else if (!w.triggered) {
                w.triggered = true;
                
                // Create echo from target
                echos.push({
                    phone: w.phone,
                    x: target.x,
                    y: target.y,
                    radius: 0,
                    maxRadius: w.maxRadius,
                    color: CONFIG.ECHO_COLOR
                });
                
                // Calculate realistic travel time
                const travelTime = calculateTravelTime(w.maxRadius);
                analysisResults.push({
                    nodeId: w.phone.id,
                    distance: pixelsToMeters(w.maxRadius),
                    time: travelTime
                });
                
                addLog(`Node ${w.phone.id}: Reflection detected @ ${travelTime.toFixed(1)}ms`, 'info');
                
                // Mark nearby walls as detected
                detectWallsFromNode(w.phone, target);
            }
        });
        
        if (allTriggered) {
            animationState = 'echoing';
            updateStatus('scanning', 'RECEIVING ECHOES');
        }
    }
    
    if (animationState === 'echoing') {
        let allReturned = true;
        
        echos.forEach(e => {
            if (e.radius < e.maxRadius) {
                e.radius += CONFIG.ECHO_SPEED * dt;
                allReturned = false;
            }
        });
        
        if (allReturned) {
            animationState = 'locked';
            const scanTime = (performance.now() - scanStartTime).toFixed(0);
            addLog(`BISMAYA Multilateration Complete. Target locked in ${scanTime}ms.`, 'success');
            scanBtn.textContent = 'RESET SYSTEM';
            scanBtn.classList.remove('scanning');
            updateStatus('locked', 'TARGET LOCKED');
            updateStats();
        }
    }
    
    // Draw all elements
    drawWaves();
    drawEchos();
    drawTriangulationLines();
    
    ctx.globalCompositeOperation = 'source-over';
    drawPhones();
    drawTarget();
    
    // Update coordinates display
    updateTargetCoordinates();
    
    requestAnimationFrame(animate);
}

function detectWallsFromNode(node, targetPos) {
    // Simple wall detection based on signal path
    const angle = Math.atan2(targetPos.y - node.y, targetPos.x - node.x);
    
    detectedWalls.forEach(wall => {
        // Check if signal path intersects wall
        const dx = wall.x2 - wall.x1;
        const dy = wall.y2 - wall.y1;
        
        // Simplified detection - mark walls that are "behind" the target from node perspective
        if (wall.y1 === wall.y2) { // Horizontal wall
            if ((wall.y1 < targetPos.y && node.y > targetPos.y) || 
                (wall.y1 > targetPos.y && node.y < targetPos.y)) {
                wall.detected = true;
            }
        }
        if (wall.x1 === wall.x2) { // Vertical wall
            if ((wall.x1 < targetPos.x && node.x > targetPos.x) || 
                (wall.x1 > targetPos.x && node.x < targetPos.x)) {
                wall.detected = true;
            }
        }
    });
}

// ==================== INITIALIZATION ====================

function init() {
    addLog('System online. Project BISMAYA initialized.', 'success');
    addLog('Perimeter nodes calibrated and active.', 'info');
    addLog('Awaiting scan command...', 'normal');
    updateStatus('', 'SYSTEM READY');
    updateTargetCoordinates();
    
    // Start animation loop
    requestAnimationFrame(animate);
}

// Start the application
init();
