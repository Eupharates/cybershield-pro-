(function () {
  const THEME = {
    text: '#e8f3ff',
    muted: '#8fa7d4',
    grid: 'rgba(24, 224, 255, 0.12)',
    panel: '#081120',
    cyan: '#18e0ff',
    green: '#3ef2b2',
    violet: '#8f5bff',
    yellow: '#ffd166',
    red: '#ff5a7a'
  };

  let tooltipNode = null;
  let pinnedCanvas = null;

  function animateCanvas(canvas, renderFrame) {
    if (!canvas) return;
    if (canvas.__animFrame) cancelAnimationFrame(canvas.__animFrame);
    renderFrame(1);
    canvas.__animFrame = null;
  }

  function ensureTooltip() {
    if (tooltipNode) return tooltipNode;
    tooltipNode = document.createElement('div');
    tooltipNode.className = 'chart-tooltip';
    document.body.appendChild(tooltipNode);
    return tooltipNode;
  }

  function hideTooltip() {
    if (tooltipNode) tooltipNode.classList.remove('visible');
  }

  function showTooltip(region, clientX, clientY) {
    const tooltip = ensureTooltip();
    tooltip.textContent = region.label;
    tooltip.style.left = `${clientX + 14}px`;
    tooltip.style.top = `${clientY + 14}px`;
    tooltip.classList.add('visible');
  }

  function setActiveCard(canvas, active) {
    const card = canvas?.closest('.chart-card');
    if (card) card.classList.toggle('is-active', !!active);
  }

  function emitChartFocus(canvas, region) {
    if (!canvas) return;
    window.dispatchEvent(new CustomEvent('cybershield:chart-focus', {
      detail: {
        canvasId: canvas.id || '',
        title: canvas.closest('.chart-card')?.querySelector('h3')?.textContent || 'Chart Detail',
        subtitle: canvas.closest('.chart-card')?.querySelector('.chart-subtitle')?.textContent || '',
        label: region?.label || ''
      }
    }));
  }

  function attachTooltip(canvas, regions) {
    if (!canvas) return;
    const safeRegions = Array.isArray(regions) ? regions : [];
    canvas.__chartRegions = safeRegions;
    if (canvas.__tooltipBound) return;
    canvas.__tooltipBound = true;
    canvas.addEventListener('mousemove', (event) => {
      const rect = canvas.getBoundingClientRect();
      const scaleX = canvas.width / rect.width;
      const scaleY = canvas.height / rect.height;
      const x = (event.clientX - rect.left) * scaleX;
      const y = (event.clientY - rect.top) * scaleY;
      const region = (canvas.__chartRegions || []).find((item) => {
        if (item.type === 'rect') {
          return x >= item.x && x <= item.x + item.width && y >= item.y && y <= item.y + item.height;
        }
        if (item.type === 'circle') {
          const dx = x - item.x;
          const dy = y - item.y;
          return Math.sqrt(dx * dx + dy * dy) <= item.radius;
        }
        if (item.type === 'arc') {
          const dx = x - item.cx;
          const dy = y - item.cy;
          const distance = Math.sqrt(dx * dx + dy * dy);
          let angle = Math.atan2(dy, dx);
          if (angle < -Math.PI / 2) angle += Math.PI * 2;
          const normalized = angle < -Math.PI / 2 ? angle + Math.PI * 2 : angle;
          return distance >= item.innerRadius && distance <= item.outerRadius && normalized >= item.start && normalized <= item.end;
        }
        return false;
      });
      if (!region) {
        if (pinnedCanvas === canvas) return;
        hideTooltip();
        return;
      }
      showTooltip(region, event.clientX, event.clientY);
    });
    canvas.addEventListener('mouseleave', () => {
      if (pinnedCanvas !== canvas) hideTooltip();
    });
    canvas.addEventListener('click', (event) => {
      const rect = canvas.getBoundingClientRect();
      const scaleX = canvas.width / rect.width;
      const scaleY = canvas.height / rect.height;
      const x = (event.clientX - rect.left) * scaleX;
      const y = (event.clientY - rect.top) * scaleY;
      const region = (canvas.__chartRegions || []).find((item) => {
        if (item.type === 'rect') {
          return x >= item.x && x <= item.x + item.width && y >= item.y && y <= item.y + item.height;
        }
        if (item.type === 'circle') {
          const dx = x - item.x;
          const dy = y - item.y;
          return Math.sqrt(dx * dx + dy * dy) <= item.radius;
        }
        if (item.type === 'arc') {
          const dx = x - item.cx;
          const dy = y - item.cy;
          const distance = Math.sqrt(dx * dx + dy * dy);
          let angle = Math.atan2(dy, dx);
          if (angle < -Math.PI / 2) angle += Math.PI * 2;
          return distance >= item.innerRadius && distance <= item.outerRadius && angle >= item.start && angle <= item.end;
        }
        return false;
      });
      if (!region) {
        if (pinnedCanvas === canvas) {
          pinnedCanvas = null;
          setActiveCard(canvas, false);
          hideTooltip();
          emitChartFocus(canvas, null);
        }
        return;
      }
      if (pinnedCanvas && pinnedCanvas !== canvas) {
        setActiveCard(pinnedCanvas, false);
      }
      pinnedCanvas = canvas;
      setActiveCard(canvas, true);
      showTooltip(region, event.clientX, event.clientY);
      emitChartFocus(canvas, region);
    });
  }

  function roundedRect(ctx, x, y, width, height, radius) {
    const r = Math.min(radius, width / 2, height / 2);
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + width, y, x + width, y + height, r);
    ctx.arcTo(x + width, y + height, x, y + height, r);
    ctx.arcTo(x, y + height, x, y, r);
    ctx.arcTo(x, y, x + width, y, r);
    ctx.closePath();
  }

  function paintChartSurface(ctx, canvas) {
    const gradient = ctx.createLinearGradient(0, 0, canvas.width, canvas.height);
    gradient.addColorStop(0, 'rgba(11, 19, 36, 0.96)');
    gradient.addColorStop(1, 'rgba(5, 10, 20, 0.92)');
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    roundedRect(ctx, 0, 0, canvas.width, canvas.height, 20);
    ctx.fillStyle = gradient;
    ctx.fill();
    ctx.strokeStyle = 'rgba(24, 224, 255, 0.14)';
    ctx.lineWidth = 1;
    ctx.stroke();
  }

  function getStats(entries) {
    const safe = entries.filter((entry) => entry.status && entry.status.label === 'Safe').length;
    const suspicious = entries.filter((entry) => entry.status && entry.status.label === 'Suspicious').length;
    const dangerous = entries.filter((entry) => entry.status && entry.status.label === 'Dangerous').length;
    return { total: entries.length, safe, suspicious, dangerous };
  }

  function renderSearchList(entries, limit, className) {
    const { escapeHtml, formatDate } = window.CSAuth;
    return entries.slice(0, limit).map((entry) => `
      <article class="${className || 'item'}">
        <div>
          <strong>${escapeHtml(entry.featureLabel || entry.type || 'Security Check')}</strong>
          <p>${escapeHtml(entry.target || entry.summary || 'No target provided')}</p>
          <small>${formatDate(entry.createdAt, true)} by ${escapeHtml(entry.userEmail)}</small>
        </div>
        <span class="${className === 'recent-item' ? 'result-badge' : 'status-pill'} ${entry.status ? entry.status.className : 'safe'}">${entry.score != null ? entry.score : entry.status ? entry.status.label : 'Saved'}</span>
      </article>
    `).join('');
  }

  function drawThreatPie(canvas, stats) {
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const slices = [
      { label: 'Safe', value: stats.safe, color: THEME.cyan },
      { label: 'Suspicious', value: stats.suspicious, color: THEME.violet },
      { label: 'Dangerous', value: stats.dangerous, color: THEME.red }
    ];
    const total = Math.max(1, slices.reduce((sum, slice) => sum + slice.value, 0));
    animateCanvas(canvas, (progress) => {
      paintChartSurface(ctx, canvas);
      const centerX = 120;
      const centerY = 130;
      const radius = 78;
      const tooltipRegions = [];
      let start = -Math.PI / 2;

      slices.forEach((slice) => {
        const angle = (slice.value / total) * Math.PI * 2 * progress;
        ctx.beginPath();
        ctx.moveTo(centerX, centerY);
        ctx.arc(centerX, centerY, radius, start, start + angle);
        ctx.closePath();
        ctx.fillStyle = slice.value ? slice.color : 'rgba(255,255,255,0.05)';
        ctx.fill();
        if (progress > 0.96) {
          tooltipRegions.push({
            type: 'arc',
            cx: centerX,
            cy: centerY,
            innerRadius: 38,
            outerRadius: radius,
            start,
            end: start + (slice.value / total) * Math.PI * 2,
            label: `${slice.label}: ${slice.value}`
          });
        }
        start += angle;
      });

      ctx.beginPath();
      ctx.arc(centerX, centerY, 38, 0, Math.PI * 2);
      ctx.fillStyle = THEME.panel;
      ctx.fill();
      ctx.fillStyle = THEME.text;
      ctx.font = '700 16px Orbitron';
      ctx.fillText(String(Math.round(stats.total * progress)), centerX - 8, centerY + 6);
      ctx.font = '500 13px Poppins';
      slices.forEach((slice, index) => {
        const y = 72 + index * 48;
        ctx.globalAlpha = Math.max(0.2, progress);
        ctx.fillStyle = slice.color;
        ctx.fillRect(230, y, 18, 18);
        ctx.fillStyle = THEME.text;
        ctx.fillText(`${slice.label}: ${slice.value}`, 258, y + 14);
        ctx.globalAlpha = 1;
      });
      attachTooltip(canvas, tooltipRegions);
    });
  }

  function drawHistory(canvas, entries) {
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const map = new Map();
    entries.forEach((entry) => {
      const day = new Date(entry.createdAt).toLocaleDateString('en-CA');
      map.set(day, (map.get(day) || 0) + 1);
    });
    const values = Array.from(map.entries()).sort((a, b) => a[0].localeCompare(b[0])).slice(-7);
    const labels = values.length ? values.map((entry) => entry[0].slice(5)) : ['No data'];
    const totals = values.length ? values.map((entry) => entry[1]) : [0];
    const max = Math.max(1, ...totals);
    const padding = 42;
    const width = canvas.width - padding * 2;
    const height = canvas.height - padding * 2;

    animateCanvas(canvas, (progress) => {
      paintChartSurface(ctx, canvas);
      const tooltipRegions = [];
      ctx.strokeStyle = THEME.grid;
      ctx.lineWidth = 1;
      for (let i = 0; i <= 4; i += 1) {
        const y = padding + (height / 4) * i;
        ctx.beginPath();
        ctx.moveTo(padding, y);
        ctx.lineTo(canvas.width - padding, y);
        ctx.stroke();
      }

      const strokeGradient = ctx.createLinearGradient(padding, 0, canvas.width - padding, 0);
      strokeGradient.addColorStop(0, THEME.cyan);
      strokeGradient.addColorStop(1, THEME.violet);
      ctx.strokeStyle = strokeGradient;
      ctx.lineWidth = 3;
      ctx.beginPath();
      totals.forEach((value, index) => {
        const x = padding + (width / Math.max(1, totals.length - 1)) * index;
        const y = canvas.height - padding - ((value * progress) / max) * height;
        if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.stroke();

      totals.forEach((value, index) => {
        const x = padding + (width / Math.max(1, totals.length - 1)) * index;
        const y = canvas.height - padding - ((value * progress) / max) * height;
        ctx.beginPath();
        ctx.fillStyle = THEME.green;
        ctx.arc(x, y, 5, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = THEME.muted;
        ctx.font = '500 12px Poppins';
        ctx.fillText(labels[index], x - 16, canvas.height - 18);
        ctx.fillText(String(Math.round(value * progress)), x - 4, y - 12);
        if (progress > 0.96) {
          tooltipRegions.push({ type: 'circle', x, y, radius: 10, label: `${labels[index]}: ${value} scans` });
        }
      });
      attachTooltip(canvas, tooltipRegions);
    });
  }

  function drawBarChart(canvas, data, titleColor) {
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const safeData = Array.isArray(data) && data.length ? data : [{ label: 'No data', value: 0 }];
    const labels = safeData.map((item) => item.label);
    const values = safeData.map((item) => item.value);
    const max = Math.max(1, ...values);
    const width = canvas.width;
    const height = canvas.height;
    const padding = 40;
    const innerWidth = width - padding * 2;
    const innerHeight = height - padding * 2;
    const barWidth = innerWidth / Math.max(1, labels.length * 1.6);
    const colors = [THEME.cyan, THEME.green, THEME.violet, THEME.yellow, THEME.red];

    animateCanvas(canvas, (progress) => {
      paintChartSurface(ctx, canvas);
      const tooltipRegions = [];
      safeData.forEach((item, index) => {
        const value = item.value || 0;
        const x = padding + index * (barWidth * 1.6);
        const barHeight = ((value * progress) / max) * innerHeight;
        const y = height - padding - barHeight;
        const gradient = ctx.createLinearGradient(x, y, x, height - padding);
        gradient.addColorStop(0, colors[index % colors.length]);
        gradient.addColorStop(1, 'rgba(8, 17, 32, 0.55)');
        roundedRect(ctx, x, y, barWidth, barHeight, 10);
        ctx.fillStyle = gradient;
        ctx.fill();
        ctx.fillStyle = THEME.muted;
        ctx.font = '500 12px Poppins';
        ctx.fillText(labels[index], x, height - 16);
        ctx.fillStyle = THEME.text;
        ctx.fillText(String(Math.round(value * progress)), x, y - 8);
        if (progress > 0.96) {
          tooltipRegions.push({ type: 'rect', x, y: height - padding - (value / max) * innerHeight, width: barWidth, height: (value / max) * innerHeight, label: `${labels[index]}: ${value}` });
        }
      });
      if (!data || !data.length) {
        ctx.fillStyle = THEME.muted;
        ctx.font = '500 13px Poppins';
        ctx.fillText('No activity data available yet. Run scans or sign in to populate this chart.', padding, 28);
      }
      attachTooltip(canvas, tooltipRegions);
    });
  }

  function drawRiskComparison(canvas, result, recentEntries) {
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const recentWebsiteEntries = (recentEntries || []).filter((entry) => entry.feature === 'scan').slice(0, 5).reverse();
    const averageRisk = recentWebsiteEntries.length
      ? Math.round(recentWebsiteEntries.reduce((sum, entry) => sum + (entry.score || 0), 0) / recentWebsiteEntries.length)
      : 0;
    const bars = [
      { label: 'Current', value: result.score || 0, color: THEME.cyan },
      { label: 'Recent Avg', value: averageRisk, color: THEME.green }
    ];

    paintChartSurface(ctx, canvas);
    const width = canvas.width;
    const height = canvas.height;
    const padding = 42;
    const innerWidth = width - padding * 2;
    const innerHeight = height - padding * 2;
    const max = 100;
    const tooltipRegions = [];

    const zones = [
      { from: 0, to: 34, color: 'rgba(62, 242, 178, 0.10)' },
      { from: 35, to: 69, color: 'rgba(255, 209, 102, 0.10)' },
      { from: 70, to: 100, color: 'rgba(255, 90, 122, 0.10)' }
    ];

    zones.forEach((zone) => {
      const y = height - padding - (zone.to / max) * innerHeight;
      const zoneHeight = ((zone.to - zone.from + 1) / max) * innerHeight;
      ctx.fillStyle = zone.color;
      ctx.fillRect(padding, y, innerWidth, zoneHeight);
    });

    ctx.strokeStyle = THEME.grid;
    ctx.lineWidth = 1;
    for (let i = 0; i <= 5; i += 1) {
      const y = padding + (innerHeight / 5) * i;
      ctx.beginPath();
      ctx.moveTo(padding, y);
      ctx.lineTo(width - padding, y);
      ctx.stroke();
      const score = Math.round(100 - (100 / 5) * i);
      ctx.fillStyle = THEME.muted;
      ctx.font = '500 11px Poppins';
      ctx.fillText(String(score), 10, y + 4);
    }

    const barWidth = 46;
    bars.forEach((bar, index) => {
      const x = padding + 40 + index * 76;
      const barHeight = (bar.value / max) * innerHeight;
      const y = height - padding - barHeight;
      const gradient = ctx.createLinearGradient(x, y, x, height - padding);
      gradient.addColorStop(0, bar.color);
      gradient.addColorStop(1, 'rgba(7, 15, 28, 0.5)');
      ctx.fillStyle = gradient;
      ctx.fillRect(x, y, barWidth, barHeight);
      ctx.fillStyle = THEME.text;
      ctx.font = '600 12px Poppins';
      ctx.fillText(String(bar.value), x + 8, y - 10);
      ctx.fillStyle = THEME.muted;
      ctx.fillText(bar.label, x - 2, height - 18);
      tooltipRegions.push({ type: 'rect', x, y, width: barWidth, height: barHeight, label: `${bar.label}: ${bar.value}/100` });
    });

    if (recentWebsiteEntries.length > 0) {
      ctx.strokeStyle = THEME.violet;
      ctx.lineWidth = 3;
      ctx.beginPath();
      recentWebsiteEntries.forEach((entry, index) => {
        const x = padding + 230 + (index * (Math.max(70, (innerWidth - 260) / Math.max(1, recentWebsiteEntries.length - 1))));
        const y = height - padding - ((entry.score || 0) / max) * innerHeight;
        if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.stroke();

      recentWebsiteEntries.forEach((entry, index) => {
        const x = padding + 230 + (index * (Math.max(70, (innerWidth - 260) / Math.max(1, recentWebsiteEntries.length - 1))));
        const y = height - padding - ((entry.score || 0) / max) * innerHeight;
        ctx.beginPath();
        ctx.fillStyle = entry.status?.label === 'Dangerous' ? THEME.red : entry.status?.label === 'Suspicious' ? THEME.yellow : THEME.green;
        ctx.arc(x, y, 5, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = THEME.text;
        ctx.font = '600 11px Poppins';
        ctx.fillText(String(entry.score || 0), x - 8, y - 10);
        ctx.fillStyle = THEME.muted;
        ctx.fillText(`S${index + 1}`, x - 8, height - 18);
        tooltipRegions.push({ type: 'circle', x, y, radius: 10, label: `Website scan ${index + 1}: ${entry.score || 0}/100` });
      });
    } else {
      ctx.fillStyle = THEME.muted;
      ctx.font = '500 13px Poppins';
      ctx.fillText('No previous website scans yet for trend comparison.', padding + 210, height / 2);
    }

    ctx.fillStyle = THEME.text;
    ctx.font = '700 14px Orbitron';
    ctx.fillText('Risk Comparison', padding, 22);
    ctx.font = '500 12px Poppins';
    ctx.fillStyle = THEME.muted;
    ctx.fillText('Bars show current vs average risk. Purple line shows your last five website scans.', padding, 38);
    attachTooltip(canvas, tooltipRegions);
  }

  function drawFeatureRiskComparison(canvas, config) {
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const result = config.result;
    const recentEntries = (config.recentEntries || []).filter((entry) => entry.feature === config.featureKey).slice(0, 5).reverse();
    const averageRisk = recentEntries.length
      ? Math.round(recentEntries.reduce((sum, entry) => sum + (entry.score || 0), 0) / recentEntries.length)
      : 0;
    const width = canvas.width;
    const height = canvas.height;
    const padding = 42;
    const innerWidth = width - padding * 2;
    const innerHeight = height - padding * 2;
    const max = 100;
    const tooltipRegions = [];

    paintChartSurface(ctx, canvas);

    [
      { from: 0, to: 34, color: 'rgba(62, 242, 178, 0.10)' },
      { from: 35, to: 69, color: 'rgba(255, 209, 102, 0.10)' },
      { from: 70, to: 100, color: 'rgba(255, 90, 122, 0.10)' }
    ].forEach((zone) => {
      const y = height - padding - (zone.to / max) * innerHeight;
      const zoneHeight = ((zone.to - zone.from + 1) / max) * innerHeight;
      ctx.fillStyle = zone.color;
      ctx.fillRect(padding, y, innerWidth, zoneHeight);
    });

    ctx.strokeStyle = THEME.grid;
    ctx.lineWidth = 1;
    for (let i = 0; i <= 5; i += 1) {
      const y = padding + (innerHeight / 5) * i;
      ctx.beginPath();
      ctx.moveTo(padding, y);
      ctx.lineTo(width - padding, y);
      ctx.stroke();
      const score = Math.round(100 - (100 / 5) * i);
      ctx.fillStyle = THEME.muted;
      ctx.font = '500 11px Poppins';
      ctx.fillText(String(score), 10, y + 4);
    }

    const bars = [
      { label: 'Current', value: result.score || 0, color: config.primaryColor || THEME.cyan },
      { label: 'Recent Avg', value: averageRisk, color: config.secondaryColor || THEME.green }
    ];
    const barWidth = 46;
    bars.forEach((bar, index) => {
      const x = padding + 40 + index * 76;
      const barHeight = (bar.value / max) * innerHeight;
      const y = height - padding - barHeight;
      const gradient = ctx.createLinearGradient(x, y, x, height - padding);
      gradient.addColorStop(0, bar.color);
      gradient.addColorStop(1, 'rgba(7, 15, 28, 0.5)');
      ctx.fillStyle = gradient;
      ctx.fillRect(x, y, barWidth, barHeight);
      ctx.fillStyle = THEME.text;
      ctx.font = '600 12px Poppins';
      ctx.fillText(String(bar.value), x + 8, y - 10);
      ctx.fillStyle = THEME.muted;
      ctx.fillText(bar.label, x - 2, height - 18);
      tooltipRegions.push({ type: 'rect', x, y, width: barWidth, height: barHeight, label: `${bar.label}: ${bar.value}/100` });
    });

    if (recentEntries.length > 0) {
      ctx.strokeStyle = config.trendColor || THEME.violet;
      ctx.lineWidth = 3;
      ctx.beginPath();
      recentEntries.forEach((entry, index) => {
        const x = padding + 230 + (index * (Math.max(70, (innerWidth - 260) / Math.max(1, recentEntries.length - 1))));
        const y = height - padding - ((entry.score || 0) / max) * innerHeight;
        if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.stroke();

      recentEntries.forEach((entry, index) => {
        const x = padding + 230 + (index * (Math.max(70, (innerWidth - 260) / Math.max(1, recentEntries.length - 1))));
        const y = height - padding - ((entry.score || 0) / max) * innerHeight;
        ctx.beginPath();
        ctx.fillStyle = entry.status?.label === 'Dangerous' ? THEME.red : entry.status?.label === 'Suspicious' ? THEME.yellow : THEME.green;
        ctx.arc(x, y, 5, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = THEME.text;
        ctx.font = '600 11px Poppins';
        ctx.fillText(String(entry.score || 0), x - 8, y - 10);
        ctx.fillStyle = THEME.muted;
        ctx.fillText(`S${index + 1}`, x - 8, height - 18);
        tooltipRegions.push({ type: 'circle', x, y, radius: 10, label: `${config.title || 'Risk'} sample ${index + 1}: ${entry.score || 0}/100` });
      });
    } else {
      ctx.fillStyle = THEME.muted;
      ctx.font = '500 13px Poppins';
      ctx.fillText(config.emptyText || 'No previous scans yet for trend comparison.', padding + 210, height / 2);
    }

    ctx.fillStyle = THEME.text;
    ctx.font = '700 14px Orbitron';
    ctx.fillText(config.title || 'Risk Comparison', padding, 22);
    ctx.font = '500 12px Poppins';
    ctx.fillStyle = THEME.muted;
    ctx.fillText(config.subtitle || 'Bars show current vs average risk. Line shows your last five related scans.', padding, 38);
    attachTooltip(canvas, tooltipRegions);
  }

  function drawMultiLineTrend(canvas, series, labels) {
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const safeSeries = Array.isArray(series) && series.length ? series : [{ label: 'No data', color: THEME.cyan, values: [0] }];
    const safeLabels = Array.isArray(labels) && labels.length ? labels : ['No data'];
    const width = canvas.width;
    const height = canvas.height;
    const padding = 42;
    const innerWidth = width - padding * 2;
    const innerHeight = height - padding * 2;
    const allValues = safeSeries.flatMap((item) => item.values);
    const max = Math.max(1, ...allValues, 1);
    animateCanvas(canvas, (progress) => {
      paintChartSurface(ctx, canvas);

      for (let i = 0; i <= 4; i += 1) {
        const y = padding + (innerHeight / 4) * i;
        ctx.strokeStyle = THEME.grid;
        ctx.beginPath();
        ctx.moveTo(padding, y);
        ctx.lineTo(width - padding, y);
        ctx.stroke();
      }

      const tooltipRegions = [];
      safeSeries.forEach((item) => {
        ctx.strokeStyle = item.color;
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        item.values.forEach((value, index) => {
          const x = padding + (innerWidth / Math.max(1, item.values.length - 1)) * index;
          const y = height - padding - ((value * progress) / max) * innerHeight;
          if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        });
        ctx.stroke();
        item.values.forEach((value, index) => {
          const x = padding + (innerWidth / Math.max(1, item.values.length - 1)) * index;
          const y = height - padding - ((value * progress) / max) * innerHeight;
          ctx.beginPath();
          ctx.fillStyle = item.color;
          ctx.arc(x, y, 4, 0, Math.PI * 2);
          ctx.fill();
          if (progress > 0.96) {
            tooltipRegions.push({ type: 'circle', x, y: height - padding - (value / max) * innerHeight, radius: 10, label: `${item.label} on ${safeLabels[index]}: ${value}` });
          }
        });
      });

      safeLabels.forEach((label, index) => {
        const x = padding + (innerWidth / Math.max(1, safeLabels.length - 1)) * index;
        ctx.fillStyle = THEME.muted;
        ctx.font = '500 11px Poppins';
        ctx.fillText(String(label).slice(5), x - 14, height - 16);
      });

      safeSeries.forEach((item, index) => {
        const y = 18 + index * 18;
        ctx.fillStyle = item.color;
        ctx.fillRect(width - 170, y - 8, 14, 14);
        ctx.fillStyle = THEME.text;
        ctx.font = '500 12px Poppins';
        ctx.fillText(item.label, width - 150, y + 3);
      });
      if (!series || !series.some((item) => (item.values || []).some((value) => value > 0))) {
        ctx.fillStyle = THEME.muted;
        ctx.font = '500 13px Poppins';
        ctx.fillText('No timeline data available yet. Activity will appear here after real usage is stored.', padding, 28);
      }
      attachTooltip(canvas, tooltipRegions);
    });
  }

  function drawRadarChart(canvas, items) {
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    paintChartSurface(ctx, canvas);
    const width = canvas.width;
    const height = canvas.height;
    const centerX = width / 2;
    const centerY = height / 2 + 10;
    const radius = Math.min(width, height) * 0.28;
    const levels = 4;
    const safeItems = Array.isArray(items) && items.length ? items : [{ label: 'No Data', value: 0 }];
    const tooltipRegions = [];

    for (let level = 1; level <= levels; level += 1) {
      const ringRadius = (radius / levels) * level;
      ctx.beginPath();
      safeItems.forEach((item, index) => {
        const angle = (-Math.PI / 2) + ((Math.PI * 2) / safeItems.length) * index;
        const x = centerX + Math.cos(angle) * ringRadius;
        const y = centerY + Math.sin(angle) * ringRadius;
        if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.closePath();
      ctx.strokeStyle = 'rgba(24, 224, 255, 0.12)';
      ctx.lineWidth = 1;
      ctx.stroke();
    }

    safeItems.forEach((item, index) => {
      const angle = (-Math.PI / 2) + ((Math.PI * 2) / safeItems.length) * index;
      const axisX = centerX + Math.cos(angle) * radius;
      const axisY = centerY + Math.sin(angle) * radius;
      ctx.beginPath();
      ctx.moveTo(centerX, centerY);
      ctx.lineTo(axisX, axisY);
      ctx.strokeStyle = THEME.grid;
      ctx.lineWidth = 1;
      ctx.stroke();

      const labelX = centerX + Math.cos(angle) * (radius + 24);
      const labelY = centerY + Math.sin(angle) * (radius + 24);
      ctx.fillStyle = THEME.muted;
      ctx.font = '500 12px Poppins';
      ctx.fillText(item.label, labelX - 18, labelY);
    });

    ctx.beginPath();
    safeItems.forEach((item, index) => {
      const angle = (-Math.PI / 2) + ((Math.PI * 2) / safeItems.length) * index;
      const r = (Math.max(0, Math.min(100, item.value)) / 100) * radius;
      const x = centerX + Math.cos(angle) * r;
      const y = centerY + Math.sin(angle) * r;
      if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.closePath();
    const fill = ctx.createLinearGradient(centerX - radius, centerY - radius, centerX + radius, centerY + radius);
    fill.addColorStop(0, 'rgba(24, 224, 255, 0.24)');
    fill.addColorStop(1, 'rgba(143, 91, 255, 0.20)');
    ctx.fillStyle = fill;
    ctx.fill();
    ctx.strokeStyle = THEME.cyan;
    ctx.lineWidth = 2.5;
    ctx.stroke();

    safeItems.forEach((item, index) => {
      const angle = (-Math.PI / 2) + ((Math.PI * 2) / safeItems.length) * index;
      const r = (Math.max(0, Math.min(100, item.value)) / 100) * radius;
      const x = centerX + Math.cos(angle) * r;
      const y = centerY + Math.sin(angle) * r;
      ctx.beginPath();
      ctx.fillStyle = index % 2 === 0 ? THEME.green : THEME.violet;
      ctx.arc(x, y, 5, 0, Math.PI * 2);
      ctx.fill();
      tooltipRegions.push({ type: 'circle', x, y, radius: 10, label: `${item.label}: ${item.value}%` });
    });
    if (!items || !items.some((item) => (item.value || 0) > 0)) {
      ctx.fillStyle = THEME.muted;
      ctx.font = '500 13px Poppins';
      ctx.fillText('No posture metrics available yet. Admin activity will populate this radar.', 28, 30);
    }
    attachTooltip(canvas, tooltipRegions);
  }

  function drawStackedRiskBars(canvas, bars) {
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    paintChartSurface(ctx, canvas);
    const width = canvas.width;
    const height = canvas.height;
    const padding = 40;
    const innerWidth = width - padding * 2;
    const innerHeight = height - padding * 2;
    const safeBars = Array.isArray(bars) && bars.length ? bars : [{ label: 'No data', safe: 0, suspicious: 0, dangerous: 0 }];
    const max = Math.max(1, ...safeBars.map((item) => item.safe + item.suspicious + item.dangerous));
    const barWidth = innerWidth / Math.max(1, safeBars.length * 1.6);

    for (let i = 0; i <= 4; i += 1) {
      const y = padding + (innerHeight / 4) * i;
      ctx.strokeStyle = THEME.grid;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(padding, y);
      ctx.lineTo(width - padding, y);
      ctx.stroke();
    }

    const tooltipRegions = [];
    safeBars.forEach((item, index) => {
      const x = padding + index * (barWidth * 1.6);
      let cursor = height - padding;
      const segments = [
        { value: item.safe, color: THEME.cyan },
        { value: item.suspicious, color: THEME.violet },
        { value: item.dangerous, color: THEME.red }
      ];

      segments.forEach((segment) => {
        const segmentHeight = (segment.value / max) * innerHeight;
        if (!segmentHeight) return;
        cursor -= segmentHeight;
        const gradient = ctx.createLinearGradient(x, cursor, x + barWidth, cursor + segmentHeight);
        gradient.addColorStop(0, segment.color);
        gradient.addColorStop(1, 'rgba(8, 17, 32, 0.55)');
        ctx.fillStyle = gradient;
        roundedRect(ctx, x, cursor, barWidth, segmentHeight, 8);
        ctx.fill();
        tooltipRegions.push({ type: 'rect', x, y: cursor, width: barWidth, height: segmentHeight, label: `${item.label} ${segment.color === THEME.cyan ? 'Safe' : segment.color === THEME.violet ? 'Suspicious' : 'Danger'}: ${segment.value}` });
      });

      const total = item.safe + item.suspicious + item.dangerous;
      ctx.fillStyle = THEME.text;
      ctx.font = '600 11px Poppins';
      ctx.fillText(String(total), x + 8, cursor - 8);
      ctx.fillStyle = THEME.muted;
      ctx.fillText(item.label, x - 2, height - 16);
    });
    if (!bars || !bars.some((item) => (item.safe || 0) + (item.suspicious || 0) + (item.dangerous || 0) > 0)) {
      ctx.fillStyle = THEME.muted;
      ctx.font = '500 13px Poppins';
      ctx.fillText('No daily website-risk data available yet. This chart fills as scans are saved.', padding, 28);
    }

    [
      { label: 'Safe', color: THEME.cyan, x: width - 200 },
      { label: 'Suspicious', color: THEME.violet, x: width - 136 },
      { label: 'Danger', color: THEME.red, x: width - 48 }
    ].forEach((legend, index) => {
      const y = 24;
      ctx.fillStyle = legend.color;
      ctx.fillRect(legend.x, y, 12, 12);
      ctx.fillStyle = THEME.text;
      ctx.font = '500 11px Poppins';
      ctx.fillText(legend.label, legend.x + 18, y + 10);
    });
    attachTooltip(canvas, tooltipRegions);
  }

  window.CSCharts = {
    getStats,
    renderSearchList,
    drawThreatPie,
    drawHistory,
    drawBarChart,
    drawRiskComparison,
    drawFeatureRiskComparison,
    drawMultiLineTrend,
    drawRadarChart,
    drawStackedRiskBars
  };
})();
