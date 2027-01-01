/* Dfence dashboard chart (Chart.js 4, vendored).
 * Reads the suite's design tokens via CSS variables where possible.
 * No network, no trackers: Chart.js ships with the plugin.
 */
(function () {
  'use strict';
  var el = document.getElementById('sp-chart-data');
  var canvas = document.getElementById('sp-trend-chart');
  if (!el || !canvas || typeof window.Chart === 'undefined') {
    return;
  }
  var data;
  try {
    data = JSON.parse(el.textContent || '{}');
  } catch (e) {
    return;
  }
  var labels = data.labels || [];
  if (!labels.length) {
    return;
  }
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var ink = '#111827';
  Chart.defaults.font.family = "'IBM Plex Sans', -apple-system, 'Segoe UI', Roboto, Arial, sans-serif";
  Chart.defaults.color = ink;
  Chart.defaults.borderColor = 'rgba(17,24,39,0.10)';
  new window.Chart(canvas.getContext('2d'), {
    type: 'bar',
    data: {
      labels: labels,
      datasets: [
        { label: 'Allowed', data: data.allowed || [], backgroundColor: '#059669', borderRadius: 2 },
        { label: 'Challenged', data: data.challenged || [], backgroundColor: '#d97706', borderRadius: 2 },
        { label: 'Blocked', data: data.blocked || [], backgroundColor: '#dc2626', borderRadius: 2 },
        { label: 'Rate-limited', data: data.rate_limited || [], backgroundColor: '#ea580c', borderRadius: 2 },
        { label: 'Monitored', data: data.monitored || [], backgroundColor: '#94a3b8', borderRadius: 2 }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: reduceMotion ? false : { duration: 350 },
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: { position: 'bottom', labels: { boxWidth: 12, usePointStyle: true } },
        tooltip: { mode: 'index', intersect: false }
      },
      scales: {
        x: { stacked: true, grid: { display: false } },
        y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } }
      }
    }
  });
})();
