// Конфигурация приложения
window.APP_CONFIG = {
  // API endpoint (пустой = через прокси Vite, заполняется при билде если нужно)
  API_BASE: '',

  // Брейкпоинт для мобильной версии (px)
  MOBILE_BREAKPOINT: 1100,

  // Интервалы обновления данных (секунды, 0 = отключено)
  REFRESH_INTERVALS: {
    adv: 600,             // Рекламные блоки
    downloadTasks: 5      // Задачи на скачивание (когда есть processing)
  },

  // ====== ПРОГРАММЫ (СОФТЫ) ======
  // Формат: { icon, color }
  PROGRAMS: {
    // Chromium-based
    'Chrome': { icon: 'fab fa-chrome', color: '#4285f4' },
    'Chromium': { icon: 'fab fa-chrome', color: '#4285f4' },
    'Edge': { icon: 'fab fa-edge', color: '#0078d7' },
    'Opera': { icon: 'fab fa-opera', color: '#ff1b2d' },
    'Brave': { icon: 'fas fa-shield-alt', color: '#fb542b' },
    'Vivaldi': { icon: 'fas fa-globe', color: '#ef3939' },
    'CocCoc': { icon: 'fas fa-globe', color: '#00b14f' },
    'Cent': { icon: 'fas fa-globe', color: '#2196f3' },
    '360': { icon: 'fas fa-globe', color: '#00c853' },
    'QQ': { icon: 'fas fa-globe', color: '#12b7f5' },
    'CryptoTab': { icon: 'fab fa-bitcoin', color: '#f7931a' },
    'Epic': { icon: 'fas fa-shield-alt', color: '#7d4698' },
    // Firefox-based
    'Firefox': { icon: 'fab fa-firefox-browser', color: '#ff7139' },
    'Pale Moon': { icon: 'fas fa-moon', color: '#4eb8ff' },
    'Thunderbird': { icon: 'fas fa-envelope', color: '#0a84ff' },
    // FTP
    'FileZilla': { icon: 'fas fa-folder-open', color: '#bf0000' },
    'WinSCP': { icon: 'fas fa-folder', color: '#00a0d1' },
    // Дефолт
    '_default': { icon: 'fas fa-key', color: '#9ca3af' }
  },

  // ====== РАСШИРЕНИЯ ФАЙЛОВ ======
  // Формат: { icon, color, group }
  // group: text, image, table, data, archive, exec, db, crypto
  FILE_EXTENSIONS: {
    // Текстовые
    'txt': { icon: 'fas fa-file-alt', color: '#6b7280', group: 'text' },
    'log': { icon: 'fas fa-file-alt', color: '#8b5cf6', group: 'text' },
    'doc': { icon: 'fas fa-file-word', color: '#2b579a', group: 'text' },
    'docx': { icon: 'fas fa-file-word', color: '#2b579a', group: 'text' },
    'pdf': { icon: 'fas fa-file-pdf', color: '#dc2626', group: 'text' },
    'rtf': { icon: 'fas fa-file-alt', color: '#6b7280', group: 'text' },
    // Изображения
    'jpg': { icon: 'fas fa-file-image', color: '#f59e0b', group: 'image' },
    'jpeg': { icon: 'fas fa-file-image', color: '#f59e0b', group: 'image' },
    'png': { icon: 'fas fa-file-image', color: '#3b82f6', group: 'image' },
    'gif': { icon: 'fas fa-file-image', color: '#10b981', group: 'image' },
    'bmp': { icon: 'fas fa-file-image', color: '#6366f1', group: 'image' },
    'webp': { icon: 'fas fa-file-image', color: '#8b5cf6', group: 'image' },
    // Таблицы
    'xls': { icon: 'fas fa-file-excel', color: '#217346', group: 'table' },
    'xlsx': { icon: 'fas fa-file-excel', color: '#217346', group: 'table' },
    'csv': { icon: 'fas fa-file-csv', color: '#22c55e', group: 'table' },
    // Архивы
    'zip': { icon: 'fas fa-file-archive', color: '#f59e0b', group: 'archive' },
    'rar': { icon: 'fas fa-file-archive', color: '#7c3aed', group: 'archive' },
    '7z': { icon: 'fas fa-file-archive', color: '#059669', group: 'archive' },
    'tar': { icon: 'fas fa-file-archive', color: '#6b7280', group: 'archive' },
    'gz': { icon: 'fas fa-file-archive', color: '#6b7280', group: 'archive' },
    // Дефолт
    '_default': { icon: 'fas fa-file', color: '#9ca3af', group: 'other' }
  }
}
