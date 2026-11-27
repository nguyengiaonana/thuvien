/**
 * ============================================================================
 * KHKT PROJECT: HỆ THỐNG QUẢN LÝ THƯ VIỆN HỌC ĐƯỜNG KIOSK TỰ PHỤC VỤ
 * Backend: Google Apps Script (Code.gs)
 * Architecture: Zero-Trust Server-Side Validation, 2FA, 2-Step Confirmation,
 *               LockService Concurrency Control, Telegram Webhook & 30-Day Purge
 * ============================================================================
 */

const CONFIG = {
  SHEETS: {
    STUDENTS: 'Students',
    INVENTORY: 'Inventory',
    TRANSACTIONS: 'Transactions'
  },
  PROP_KEYS: {
    ADMIN_PASS_HASH: 'ADMIN_PASSWORD_HASH',
    ADMIN_SALT: 'ADMIN_PASSWORD_SALT',
    TELEGRAM_BOT_TOKEN: 'TELEGRAM_BOT_TOKEN',
    TELEGRAM_CHAT_ID: 'TELEGRAM_CHAT_ID',
    SPREADSHEET_ID: 'SPREADSHEET_ID'
  },
  TOKEN_PREFIX: {
    STUDENT: 'STU-',
    ASSET: 'AST-',
    TX: 'TX-'
  },
  SESSION_TTL_SEC: {
    ADMIN: 7200,   // 2 hours
    STUDENT: 300   // 5 minutes
  },
  RATE_LIMIT: {
    MAX_ATTEMPTS: 5,
    WINDOW_SEC: 300 // 5 minutes
  },
  RETENTION_DAYS: 30
};

/**
 * ONE-TIME SETUP FUNCTION
 * Run this manually once from the Apps Script Editor after deploying/attaching to a Google Sheet.
 * Replace the default admin password and Telegram credentials in Script Properties after running,
 * or pass them here during initial provisioning.
 */
function setupSystem() {
  const props = PropertiesService.getScriptProperties();

  // Bind active spreadsheet if available
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  if (ss) {
    props.setProperty(CONFIG.PROP_KEYS.SPREADSHEET_ID, ss.getId());
  }

  // Provision salted SHA-256 admin password if not already configured
  if (!props.getProperty(CONFIG.PROP_KEYS.ADMIN_PASS_HASH)) {
    const defaultSalt = generateSecureRandomString(16);
    // IMPORTANT: Change 'KHKT@Admin2026' immediately via setAdminPassword('your_strong_password')
    const defaultHash = sha256Hex(defaultSalt + ':' + 'KHKT@Admin2026');
    props.setProperty(CONFIG.PROP_KEYS.ADMIN_SALT, defaultSalt);
    props.setProperty(CONFIG.PROP_KEYS.ADMIN_PASS_HASH, defaultHash);
  }

  // Initialize Telegram properties placeholders if missing
  if (!props.getProperty(CONFIG.PROP_KEYS.TELEGRAM_BOT_TOKEN)) {
    props.setProperty(CONFIG.PROP_KEYS.TELEGRAM_BOT_TOKEN, '');
  }
  if (!props.getProperty(CONFIG.PROP_KEYS.TELEGRAM_CHAT_ID)) {
    props.setProperty(CONFIG.PROP_KEYS.TELEGRAM_CHAT_ID, '');
  }

  ensureSchema_();
  installDailyCleanupTrigger();

  Logger.log('System setup completed. Remember to call setAdminPassword() and setTelegramConfig() in Apps Script.');
}

/**
 * Helper to update Admin Password securely in ScriptProperties.
 * Run directly from Apps Script editor: setAdminPassword('YourNewStrongPassword')
 */
function setAdminPassword(newPlainPassword) {
  if (!newPlainPassword || String(newPlainPassword).length < 6) {
    throw new Error('Admin password must be at least 6 characters.');
  }
  const props = PropertiesService.getScriptProperties();
  const salt = generateSecureRandomString(16);
  const hash = sha256Hex(salt + ':' + String(newPlainPassword));
  props.setProperty(CONFIG.PROP_KEYS.ADMIN_SALT, salt);
  props.setProperty(CONFIG.PROP_KEYS.ADMIN_PASS_HASH, hash);
  Logger.log('Admin password updated successfully.');
}

/**
 * Helper to configure Telegram Bot credentials in ScriptProperties.
 */
function setTelegramConfig(botToken, chatId) {
  const props = PropertiesService.getScriptProperties();
  props.setProperty(CONFIG.PROP_KEYS.TELEGRAM_BOT_TOKEN, String(botToken || '').trim());
  props.setProperty(CONFIG.PROP_KEYS.TELEGRAM_CHAT_ID, String(chatId || '').trim());
  Logger.log('Telegram configuration saved.');
}

/**
 * Installs a daily 1:00 AM time-driven trigger for autoDeleteOldLogs().
 */
function installDailyCleanupTrigger() {
  const triggers = ScriptApp.getProjectTriggers();
  const exists = triggers.some(function (t) {
    return t.getHandlerFunction() === 'autoDeleteOldLogs';
  });
  if (!exists) {
    ScriptApp.newTrigger('autoDeleteOldLogs')
      .timeBased()
      .everyDays(1)
      .atHour(1)
      .create();
  }
}

/**
 * GET endpoint - health check
 */
function doGet() {
  return jsonResponse_({
    success: true,
    service: 'KHKT Kiosk Library Cloud API',
    timestamp: Date.now()
  });
}

/**
 * POST endpoint - Main API Router
 * Frontend sends JSON string with Content-Type: text/plain;charset=utf-8 to bypass CORS preflight.
 */
function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) {
      return jsonResponse_({ success: false, error: 'INVALID_REQUEST', message: 'Thiếu dữ liệu yêu cầu.' });
    }

    const payload = JSON.parse(e.postData.contents);
    const action = String(payload.action || '').trim();

    switch (action) {
      case 'verifyStudent2FA':
        return jsonResponse_(handleVerifyStudent2FA_(payload));
      case 'verifyAdminPassword':
        return jsonResponse_(handleVerifyAdminPassword_(payload));
      case 'getAvailableBooks':
        return jsonResponse_(handleGetAvailableBooks_());
      case 'requestBorrow':
        return jsonResponse_(handleRequestBorrow_(payload));
      case 'getTransactionStatus':
        return jsonResponse_(handleGetTransactionStatus_(payload));
      case 'getPendingRequests':
        return jsonResponse_(handleGetPendingRequests_(payload));
      case 'getAdminSyncState':
        return jsonResponse_(handleGetAdminSyncState_(payload));
      case 'confirmBorrowByAdmin':
        return jsonResponse_(handleConfirmBorrowByAdmin_(payload));
      case 'rejectBorrowByAdmin':
        return jsonResponse_(handleRejectBorrowByAdmin_(payload));
      case 'returnItem':
        return jsonResponse_(handleReturnItem_(payload));
      case 'manageInventory':
        return jsonResponse_(handleManageInventory_(payload));
      case 'searchBorrowers':
        return jsonResponse_(handleSearchBorrowers_(payload));
      case 'registerStudent':
        return jsonResponse_(handleRegisterStudent_(payload));
      case 'getCohortSummary':
        return jsonResponse_(handleGetCohortSummary_(payload));
      case 'bulkSetStudentStatusByYear':
        return jsonResponse_(handleBulkSetStudentStatusByYear_(payload));
      case 'exportAllLogs':
        return jsonResponse_(handleExportAllLogs_(payload));
      default:
        return jsonResponse_({ success: false, error: 'UNKNOWN_ACTION', message: 'Action không hợp lệ: ' + action });
    }
  } catch (err) {
    return jsonResponse_({
      success: false,
      error: 'SERVER_ERROR',
      message: err && err.message ? err.message : 'Lỗi máy chủ không xác định.'
    });
  }
}

/* ============================================================================
 * ACTION HANDLERS
 * ========================================================================== */

/**
 * Verifies student QR token + 6-character mixed alphanumeric 2FA code server-side.
 * Issues a short-lived studentSessionToken in CacheService.
 */
function handleVerifyStudent2FA_(payload) {
  const studentToken = String(payload.studentToken || '').trim();
  const pin = String(payload.pin || '').trim().toLowerCase();

  if (!studentToken || !/^[a-z0-9]{6}$/.test(pin) || !/[a-z]/.test(pin) || !/[0-9]/.test(pin)) {
    return { success: false, error: 'INVALID_INPUT', message: 'Mã QR hoặc mã 2FA 6 ký tự (gồm chữ và số) không hợp lệ.' };
  }

  const rateKey = 'RL_STU_' + studentToken;
  if (isRateLimited_(rateKey)) {
    return {
      success: false,
      error: 'RATE_LIMITED',
      message: 'Thử sai quá nhiều lần. Vui lòng đợi 5 phút hoặc liên hệ Thủ thư.'
    };
  }

  const sheet = getSheet_(CONFIG.SHEETS.STUDENTS);
  const rows = sheet.getDataRange().getDisplayValues();

  for (let i = 1; i < rows.length; i++) {
    const rowToken = String(rows[i][0] || '').trim();
    if (rowToken === studentToken) {
      const status = String(rows[i][5] || 'ACTIVE').trim();
      if (status !== 'ACTIVE') {
        return { success: false, error: 'STUDENT_DISABLED', message: 'Thẻ học sinh đã bị vô hiệu hóa.' };
      }

      const storedHash = String(rows[i][3] || '').trim();
      const inputHash = sha256Hex(studentToken + ':' + pin);

      if (!constantTimeEquals_(storedHash, inputHash)) {
        recordFailedAttempt_(rateKey);
        return { success: false, error: 'INVALID_2FA', message: 'Mã xác thực 2FA không chính xác.' };
      }

      clearRateLimit_(rateKey);
      const studentSessionToken = 'SS-' + generateSecureRandomString(24);
      const studentInfo = {
        studentToken: rowToken,
        fullName: String(rows[i][1] || ''),
        className: String(rows[i][2] || ''),
        schoolYear: String(rows[i][6] || '')
      };

      CacheService.getScriptCache().put(
        studentSessionToken,
        JSON.stringify(studentInfo),
        CONFIG.SESSION_TTL_SEC.STUDENT
      );

      return {
        success: true,
        studentSessionToken: studentSessionToken,
        student: studentInfo
      };
    }
  }

  recordFailedAttempt_(rateKey);
  return { success: false, error: 'STUDENT_NOT_FOUND', message: 'Không tìm thấy mã thẻ học sinh hợp lệ.' };
}

/**
 * Verifies admin password via salted SHA-256 against ScriptProperties.
 * Issues an adminSessionToken in CacheService.
 */
function handleVerifyAdminPassword_(payload) {
  const password = String(payload.password || '');
  if (!password) {
    return { success: false, error: 'INVALID_INPUT', message: 'Vui lòng nhập mật khẩu quản trị.' };
  }

  const rateKey = 'RL_ADMIN_GLOBAL';
  if (isRateLimited_(rateKey)) {
    return {
      success: false,
      error: 'RATE_LIMITED',
      message: 'Nhập sai mật khẩu quá 5 lần. Vui lòng đợi 5 phút.'
    };
  }

  const props = PropertiesService.getScriptProperties();
  const salt = props.getProperty(CONFIG.PROP_KEYS.ADMIN_SALT);
  const storedHash = props.getProperty(CONFIG.PROP_KEYS.ADMIN_PASS_HASH);

  if (!salt || !storedHash) {
    return {
      success: false,
      error: 'NOT_CONFIGURED',
      message: 'Hệ thống chưa chạy setupSystem() trên Google Apps Script.'
    };
  }

  const candidateHash = sha256Hex(salt + ':' + password);
  if (!constantTimeEquals_(storedHash, candidateHash)) {
    recordFailedAttempt_(rateKey);
    return { success: false, error: 'INVALID_PASSWORD', message: 'Mật khẩu Thủ thư không chính xác.' };
  }

  clearRateLimit_(rateKey);
  const adminSessionToken = 'AS-' + generateSecureRandomString(32);
  CacheService.getScriptCache().put(
    adminSessionToken,
    JSON.stringify({ role: 'LIBRARIAN', createdAt: Date.now() }),
    CONFIG.SESSION_TTL_SEC.ADMIN
  );

  return {
    success: true,
    adminSessionToken: adminSessionToken,
    expiresIn: CONFIG.SESSION_TTL_SEC.ADMIN
  };
}

/**
 * Returns live book catalog for Kiosk & Inventory UI.
 */
function handleGetAvailableBooks_() {
  const sheet = getSheet_(CONFIG.SHEETS.INVENTORY);
  const rows = sheet.getDataRange().getValues();
  const books = [];

  for (let i = 1; i < rows.length; i++) {
    const assetToken = String(rows[i][0] || '').trim();
    if (!assetToken) continue;
    books.push({
      assetToken: assetToken,
      itemName: String(rows[i][1] || ''),
      category: String(rows[i][2] || ''),
      totalQty: Number(rows[i][3] || 0),
      availableQty: Number(rows[i][4] || 0),
      updatedAt: Number(rows[i][5] || 0)
    });
  }

  return { success: true, books: books, serverTime: Date.now() };
}

/**
 * Step 1 of 2-Step Confirmation Workflow:
 * Student requests to borrow a book -> Creates PENDING_CONFIRMATION transaction.
 */
function handleRequestBorrow_(payload) {
  const studentSessionToken = String(payload.studentSessionToken || '').trim();
  const assetToken = String(payload.assetToken || '').trim();

  const session = validateStudentSession_(studentSessionToken);
  if (!session) {
    return { success: false, error: 'SESSION_EXPIRED', message: 'Phiên xác thực đã hết hạn. Vui lòng quét lại thẻ và nhập 2FA.' };
  }
  if (!assetToken) {
    return { success: false, error: 'INVALID_ASSET', message: 'Mã tài sản sách không hợp lệ.' };
  }

  const lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    const invSheet = getSheet_(CONFIG.SHEETS.INVENTORY);
    const invRows = invSheet.getDataRange().getValues();
    let bookRow = null;
    for (let i = 1; i < invRows.length; i++) {
      if (String(invRows[i][0] || '').trim() === assetToken) {
        bookRow = invRows[i];
        break;
      }
    }

    if (!bookRow) {
      return { success: false, error: 'BOOK_NOT_FOUND', message: 'Không tìm thấy sách trong kho.' };
    }

    const availableQty = Number(bookRow[4] || 0);
    if (availableQty <= 0) {
      return { success: false, error: 'OUT_OF_STOCK', message: 'Sách này hiện đã hết trong kho.' };
    }

    const txSheet = getSheet_(CONFIG.SHEETS.TRANSACTIONS);
    const txRows = txSheet.getDataRange().getValues();

    // Prevent duplicate pending request by same student for the same book
    for (let j = 1; j < txRows.length; j++) {
      if (
        String(txRows[j][1] || '') === session.studentToken &&
        String(txRows[j][4] || '') === assetToken &&
        String(txRows[j][6] || '') === 'PENDING_CONFIRMATION'
      ) {
        return {
          success: true,
          txId: String(txRows[j][0]),
          status: 'PENDING_CONFIRMATION',
          itemName: String(bookRow[1]),
          message: 'Yêu cầu đang chờ Thủ thư xác nhận.'
        };
      }
    }

    const txId = generateUniqueToken_(CONFIG.TOKEN_PREFIX.TX, 8, txSheet, 0);
    const now = Date.now();
    const itemName = String(bookRow[1] || '');

    txSheet.appendRow([
      txId,
      session.studentToken,
      session.fullName,
      session.className,
      assetToken,
      itemName,
      'PENDING_CONFIRMATION',
      now,
      '',
      '',
      'Kiosk Self-Service Request'
    ]);

    return {
      success: true,
      txId: txId,
      status: 'PENDING_CONFIRMATION',
      itemName: itemName,
      requestTime: now
    };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Allows Kiosk Student View to poll status of their pending transaction.
 */
function handleGetTransactionStatus_(payload) {
  const studentSessionToken = String(payload.studentSessionToken || '').trim();
  const txId = String(payload.txId || '').trim();

  const session = validateStudentSession_(studentSessionToken);
  if (!session) {
    return { success: false, error: 'SESSION_EXPIRED', message: 'Phiên học sinh đã hết hạn.' };
  }

  const txSheet = getSheet_(CONFIG.SHEETS.TRANSACTIONS);
  const rows = txSheet.getDataRange().getValues();
  for (let i = 1; i < rows.length; i++) {
    if (String(rows[i][0] || '') === txId && String(rows[i][1] || '') === session.studentToken) {
      return {
        success: true,
        txId: txId,
        status: String(rows[i][6] || ''),
        itemName: String(rows[i][5] || ''),
        borrowTime: rows[i][8] ? Number(rows[i][8]) : null
      };
    }
  }
  return { success: false, error: 'TX_NOT_FOUND', message: 'Không tìm thấy giao dịch.' };
}

/**
 * Fetches all PENDING_CONFIRMATION transactions for Librarian Real-Time Queue.
 */
function handleGetPendingRequests_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const txSheet = getSheet_(CONFIG.SHEETS.TRANSACTIONS);
  const txRows = txSheet.getDataRange().getValues();

  // Build quick stock map
  const invSheet = getSheet_(CONFIG.SHEETS.INVENTORY);
  const invRows = invSheet.getDataRange().getValues();
  const stockMap = {};
  for (let k = 1; k < invRows.length; k++) {
    stockMap[String(invRows[k][0] || '').trim()] = Number(invRows[k][4] || 0);
  }

  const pending = [];
  for (let i = 1; i < txRows.length; i++) {
    if (String(txRows[i][6] || '') === 'PENDING_CONFIRMATION') {
      const assetToken = String(txRows[i][4] || '');
      pending.push({
        txId: String(txRows[i][0] || ''),
        studentToken: String(txRows[i][1] || ''),
        studentName: String(txRows[i][2] || ''),
        studentClass: String(txRows[i][3] || ''),
        assetToken: assetToken,
        itemName: String(txRows[i][5] || ''),
        status: 'PENDING_CONFIRMATION',
        requestTime: Number(txRows[i][7] || 0),
        currentAvailableQty: stockMap.hasOwnProperty(assetToken) ? stockMap[assetToken] : 0
      });
    }
  }

  pending.sort(function (a, b) { return b.requestTime - a.requestTime; });
  return { success: true, pending: pending, serverTime: Date.now() };
}

/**
 * Combined real-time sync endpoint for Librarian / Admin Desk.
 * Keeps Queue, Inventory, Active Borrowers, and Cohorts synchronized across multiple machines in 1 request.
 */
function handleGetAdminSyncState_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const query = String(payload.query || '').trim().toLowerCase();

  // 1. Inventory
  const invSheet = getSheet_(CONFIG.SHEETS.INVENTORY);
  const invRows = invSheet.getDataRange().getValues();
  const books = [];
  const stockMap = {};
  for (let k = 1; k < invRows.length; k++) {
    const assetToken = String(invRows[k][0] || '').trim();
    if (!assetToken) continue;
    const avail = Number(invRows[k][4] || 0);
    stockMap[assetToken] = avail;
    books.push({
      assetToken: assetToken,
      itemName: String(invRows[k][1] || ''),
      category: String(invRows[k][2] || ''),
      totalQty: Number(invRows[k][3] || 0),
      availableQty: avail,
      updatedAt: Number(invRows[k][5] || 0)
    });
  }

  // 2. Transactions (Pending + Active Borrowers)
  const txSheet = getSheet_(CONFIG.SHEETS.TRANSACTIONS);
  const txRows = txSheet.getDataRange().getDisplayValues();
  const txRawRows = txSheet.getDataRange().getValues();
  const pending = [];
  const borrowers = [];

  for (let i = 1; i < txRows.length; i++) {
    const txId = String(txRows[i][0] || '').trim();
    if (!txId) continue;
    const status = String(txRows[i][6] || '').trim();
    const studentToken = String(txRows[i][1] || '');
    const studentName = String(txRows[i][2] || '');
    const studentClass = String(txRows[i][3] || '');
    const assetToken = String(txRows[i][4] || '');
    const itemName = String(txRows[i][5] || '');
    const requestTime = Number(txRawRows[i][7] || 0);
    const borrowTime = Number(txRawRows[i][8] || 0);

    if (status === 'PENDING_CONFIRMATION') {
      pending.push({
        txId: txId,
        studentToken: studentToken,
        studentName: studentName,
        studentClass: studentClass,
        assetToken: assetToken,
        itemName: itemName,
        status: 'PENDING_CONFIRMATION',
        requestTime: requestTime,
        currentAvailableQty: stockMap.hasOwnProperty(assetToken) ? stockMap[assetToken] : 0
      });
    } else if (status === 'BORROWING') {
      if (
        !query ||
        studentName.toLowerCase().indexOf(query) !== -1 ||
        studentClass.toLowerCase().indexOf(query) !== -1 ||
        itemName.toLowerCase().indexOf(query) !== -1 ||
        txId.toLowerCase().indexOf(query) !== -1
      ) {
        borrowers.push({
          txId: txId,
          studentToken: studentToken,
          studentName: studentName,
          studentClass: studentClass,
          assetToken: assetToken,
          itemName: itemName,
          status: 'BORROWING',
          requestTime: requestTime,
          borrowTime: borrowTime
        });
      }
    }
  }

  pending.sort(function (a, b) { return b.requestTime - a.requestTime; });
  borrowers.sort(function (a, b) { return b.borrowTime - a.borrowTime; });

  // 3. Students Cohorts & Duplicate Check
  const stuSheet = getSheet_(CONFIG.SHEETS.STUDENTS);
  ensureStudentsSchoolYearCol_(stuSheet);
  const stuRows = stuSheet.getDataRange().getDisplayValues();
  const groups = {};
  const nameClassSeen = {};

  for (let s = 1; s < stuRows.length; s++) {
    const token = String(stuRows[s][0] || '').trim();
    if (!token) continue;
    const fullName = String(stuRows[s][1] || '').trim();
    const className = String(stuRows[s][2] || '').trim();
    const schoolYear = String(stuRows[s][6] || '').trim() || '(Chưa gắn năm học)';
    const stuStatus = String(stuRows[s][5] || 'ACTIVE').trim();

    if (!groups[schoolYear]) {
      groups[schoolYear] = { schoolYear: schoolYear, activeCount: 0, disabledCount: 0, totalCount: 0 };
    }
    groups[schoolYear].totalCount++;
    if (stuStatus === 'ACTIVE') {
      groups[schoolYear].activeCount++;
      const dupKey = normalizeTextKey_(fullName) + '||' + normalizeTextKey_(className);
      if (!nameClassSeen[dupKey]) {
        nameClassSeen[dupKey] = { fullName: fullName, className: className, tokens: [] };
      }
      nameClassSeen[dupKey].tokens.push(token);
    } else {
      groups[schoolYear].disabledCount++;
    }
  }

  const duplicates = [];
  Object.keys(nameClassSeen).forEach(function (k) {
    if (nameClassSeen[k].tokens.length > 1) {
      duplicates.push(nameClassSeen[k]);
    }
  });

  const cohorts = Object.keys(groups).sort().map(function (k) { return groups[k]; });

  return {
    success: true,
    pending: pending,
    books: books,
    borrowers: borrowers,
    cohorts: cohorts,
    duplicates: duplicates,
    serverTime: Date.now()
  };
}

/**
 * Step 2 of 2-Step Confirmation Workflow ("HOÀN THÀNH"):
 * Verifies Admin session, decrements availableQty atomically under LockService,
 * transitions transaction from PENDING_CONFIRMATION -> BORROWING, and sends Telegram alert.
 */
function handleConfirmBorrowByAdmin_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const txId = String(payload.txId || '').trim();
  if (!txId) {
    return { success: false, error: 'INVALID_INPUT', message: 'Thiếu mã giao dịch.' };
  }

  const lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    const txSheet = getSheet_(CONFIG.SHEETS.TRANSACTIONS);
    const txRows = txSheet.getDataRange().getValues();
    let txRowIndex = -1;
    let txData = null;

    for (let i = 1; i < txRows.length; i++) {
      if (String(txRows[i][0] || '') === txId) {
        txRowIndex = i + 1;
        txData = txRows[i];
        break;
      }
    }

    if (!txData) {
      return { success: false, error: 'TX_NOT_FOUND', message: 'Không tìm thấy yêu cầu mượn.' };
    }
    if (String(txData[6] || '') !== 'PENDING_CONFIRMATION') {
      return { success: false, error: 'INVALID_STATE', message: 'Giao dịch này đã được xử lý trước đó.' };
    }

    const assetToken = String(txData[4] || '').trim();
    const invSheet = getSheet_(CONFIG.SHEETS.INVENTORY);
    const invRows = invSheet.getDataRange().getValues();
    let invRowIndex = -1;
    let currentQty = 0;

    for (let j = 1; j < invRows.length; j++) {
      if (String(invRows[j][0] || '').trim() === assetToken) {
        invRowIndex = j + 1;
        currentQty = Number(invRows[j][4] || 0);
        break;
      }
    }

    if (invRowIndex === -1) {
      return { success: false, error: 'BOOK_NOT_FOUND', message: 'Không tìm thấy sách tương ứng trong kho.' };
    }
    if (currentQty <= 0) {
      return { success: false, error: 'OUT_OF_STOCK', message: 'Sách đã hết số lượng khả dụng, không thể xuất kho.' };
    }

    const now = Date.now();
    const newQty = currentQty - 1;

    // Atomic update in Sheets
    invSheet.getRange(invRowIndex, 5).setValue(newQty);
    invSheet.getRange(invRowIndex, 6).setValue(now);

    txSheet.getRange(txRowIndex, 7).setValue('BORROWING');
    txSheet.getRange(txRowIndex, 9).setValue(now);

    const studentName = String(txData[2] || '');
    const studentClass = String(txData[3] || '');
    const itemName = String(txData[5] || '');

    // Dispatch Telegram Notification
    const tgMessage = [
      '📚 *XÁC NHẬN MƯỢN SÁCH THÀNH CÔNG*',
      '• Học sinh: *' + escapeMarkdown_(studentName) + '* (' + escapeMarkdown_(studentClass) + ')',
      '• Tài liệu: *' + escapeMarkdown_(itemName) + '*',
      '• Mã giao dịch: `' + txId + '`',
      '• Tồn kho còn lại: *' + newQty + '*',
      '• Thời gian: ' + formatDateVN_(now)
    ].join('\n');
    sendTelegramNotification_(tgMessage);

    return {
      success: true,
      txId: txId,
      status: 'BORROWING',
      newAvailableQty: newQty,
      borrowTime: now
    };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Rejects/Cancels a PENDING_CONFIRMATION request ("HỦY").
 */
function handleRejectBorrowByAdmin_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const txId = String(payload.txId || '').trim();
  const lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    const txSheet = getSheet_(CONFIG.SHEETS.TRANSACTIONS);
    const txRows = txSheet.getDataRange().getValues();
    for (let i = 1; i < txRows.length; i++) {
      if (String(txRows[i][0] || '') === txId) {
        if (String(txRows[i][6] || '') !== 'PENDING_CONFIRMATION') {
          return { success: false, error: 'INVALID_STATE', message: 'Giao dịch không còn ở trạng thái chờ duyệt.' };
        }
        const now = Date.now();
        txSheet.getRange(i + 1, 7).setValue('REJECTED');
        txSheet.getRange(i + 1, 10).setValue(now);
        txSheet.getRange(i + 1, 11).setValue('Rejected by Librarian');
        return { success: true, txId: txId, status: 'REJECTED' };
      }
    }
    return { success: false, error: 'TX_NOT_FOUND', message: 'Không tìm thấy giao dịch.' };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Processes book return ("TRẢ SÁCH"):
 * Sets status = 'RETURNED', sets returnTime = Date.now() (starting 30-day retention clock),
 * increments availableQty (clamped at totalQty), and notifies Telegram.
 */
function handleReturnItem_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const txId = String(payload.txId || '').trim();
  if (!txId) {
    return { success: false, error: 'INVALID_INPUT', message: 'Thiếu mã giao dịch.' };
  }

  const lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    const txSheet = getSheet_(CONFIG.SHEETS.TRANSACTIONS);
    const txRows = txSheet.getDataRange().getValues();
    let txRowIndex = -1;
    let txData = null;

    for (let i = 1; i < txRows.length; i++) {
      if (String(txRows[i][0] || '') === txId) {
        txRowIndex = i + 1;
        txData = txRows[i];
        break;
      }
    }

    if (!txData) {
      return { success: false, error: 'TX_NOT_FOUND', message: 'Không tìm thấy giao dịch.' };
    }
    if (String(txData[6] || '') !== 'BORROWING') {
      return { success: false, error: 'INVALID_STATE', message: 'Chỉ có thể trả sách đang ở trạng thái BORROWING.' };
    }

    const now = Date.now();
    const assetToken = String(txData[4] || '').trim();
    const invSheet = getSheet_(CONFIG.SHEETS.INVENTORY);
    const invRows = invSheet.getDataRange().getValues();
    let newQty = null;

    for (let j = 1; j < invRows.length; j++) {
      if (String(invRows[j][0] || '').trim() === assetToken) {
        const totalQty = Number(invRows[j][3] || 0);
        const currentQty = Number(invRows[j][4] || 0);
        newQty = Math.min(totalQty, currentQty + 1);
        invSheet.getRange(j + 1, 5).setValue(newQty);
        invSheet.getRange(j + 1, 6).setValue(now);
        break;
      }
    }

    txSheet.getRange(txRowIndex, 7).setValue('RETURNED');
    txSheet.getRange(txRowIndex, 10).setValue(now);

    const tgMessage = [
      '✅ *XÁC NHẬN TRẢ SÁCH*',
      '• Học sinh: *' + escapeMarkdown_(String(txData[2] || '')) + '* (' + escapeMarkdown_(String(txData[3] || '')) + ')',
      '• Tài liệu: *' + escapeMarkdown_(String(txData[5] || '')) + '*',
      '• Mã giao dịch: `' + txId + '`',
      '• Lưu trữ log: 30 ngày kể từ hôm nay',
      '• Thời gian: ' + formatDateVN_(now)
    ].join('\n');
    sendTelegramNotification_(tgMessage);

    return {
      success: true,
      txId: txId,
      status: 'RETURNED',
      returnTime: now,
      newAvailableQty: newQty
    };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Manages Book Inventory (add / edit / delete).
 */
function handleManageInventory_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const operation = String(payload.operation || '').trim().toLowerCase();
  const lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    const invSheet = getSheet_(CONFIG.SHEETS.INVENTORY);
    const rows = invSheet.getDataRange().getValues();
    const now = Date.now();

    if (operation === 'add') {
      const itemName = String(payload.itemName || '').trim();
      const category = String(payload.category || 'Sách tham khảo').trim();
      const totalQty = Math.max(0, parseInt(payload.totalQty, 10) || 0);
      const availableQty = payload.availableQty !== undefined && payload.availableQty !== ''
        ? Math.min(totalQty, Math.max(0, parseInt(payload.availableQty, 10) || 0))
        : totalQty;

      if (!itemName) {
        return { success: false, error: 'INVALID_INPUT', message: 'Tên sách không được để trống.' };
      }

      const assetToken = generateUniqueToken_(CONFIG.TOKEN_PREFIX.ASSET, 6, invSheet, 0);
      invSheet.appendRow([assetToken, itemName, category, totalQty, availableQty, now]);

      return {
        success: true,
        book: {
          assetToken: assetToken,
          itemName: itemName,
          category: category,
          totalQty: totalQty,
          availableQty: availableQty,
          updatedAt: now
        }
      };
    }

    if (operation === 'edit') {
      const assetToken = String(payload.assetToken || '').trim();
      const itemName = String(payload.itemName || '').trim();
      const category = String(payload.category || '').trim();
      const totalQty = Math.max(0, parseInt(payload.totalQty, 10) || 0);
      const availableQty = Math.min(totalQty, Math.max(0, parseInt(payload.availableQty, 10) || 0));

      if (!assetToken || !itemName) {
        return { success: false, error: 'INVALID_INPUT', message: 'Thiếu mã tài sản hoặc tên sách.' };
      }

      for (let i = 1; i < rows.length; i++) {
        if (String(rows[i][0] || '').trim() === assetToken) {
          invSheet.getRange(i + 1, 2, 1, 5).setValues([[itemName, category, totalQty, availableQty, now]]);
          return {
            success: true,
            book: {
              assetToken: assetToken,
              itemName: itemName,
              category: category,
              totalQty: totalQty,
              availableQty: availableQty,
              updatedAt: now
            }
          };
        }
      }
      return { success: false, error: 'BOOK_NOT_FOUND', message: 'Không tìm thấy sách cần cập nhật.' };
    }

    if (operation === 'delete') {
      const assetToken = String(payload.assetToken || '').trim();
      if (!assetToken) {
        return { success: false, error: 'INVALID_INPUT', message: 'Thiếu mã tài sản cần xóa.' };
      }

      for (let i = rows.length - 1; i >= 1; i--) {
        if (String(rows[i][0] || '').trim() === assetToken) {
          invSheet.deleteRow(i + 1);
          return { success: true, deletedAssetToken: assetToken };
        }
      }
      return { success: false, error: 'BOOK_NOT_FOUND', message: 'Không tìm thấy sách cần xóa.' };
    }

    return { success: false, error: 'INVALID_OPERATION', message: 'Thao tác kho không hợp lệ.' };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Searches active borrowings (status === 'BORROWING') by student name, class, or book title.
 */
function handleSearchBorrowers_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const query = String(payload.query || '').trim().toLowerCase();
  const txSheet = getSheet_(CONFIG.SHEETS.TRANSACTIONS);
  const rows = txSheet.getDataRange().getValues();
  const results = [];

  for (let i = 1; i < rows.length; i++) {
    if (String(rows[i][6] || '') !== 'BORROWING') continue;

    const studentName = String(rows[i][2] || '');
    const studentClass = String(rows[i][3] || '');
    const itemName = String(rows[i][5] || '');
    const txId = String(rows[i][0] || '');

    if (
      !query ||
      studentName.toLowerCase().indexOf(query) !== -1 ||
      studentClass.toLowerCase().indexOf(query) !== -1 ||
      itemName.toLowerCase().indexOf(query) !== -1 ||
      txId.toLowerCase().indexOf(query) !== -1
    ) {
      results.push({
        txId: txId,
        studentToken: String(rows[i][1] || ''),
        studentName: studentName,
        studentClass: studentClass,
        assetToken: String(rows[i][4] || ''),
        itemName: itemName,
        status: 'BORROWING',
        requestTime: Number(rows[i][7] || 0),
        borrowTime: Number(rows[i][8] || 0)
      });
    }
  }

  results.sort(function (a, b) { return b.borrowTime - a.borrowTime; });
  return { success: true, borrowers: results };
}

/**
 * Registers a new Student:
 * Generates cryptographically random Student Token (STU-xxxxxx) & 6-char mixed 2FA code ([a-z0-9] with letters + digits).
 * Stores salted hash in Google Sheets and returns plaintext 2FA code ONCE for QR Card printing.
 */
function handleRegisterStudent_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const fullName = String(payload.fullName || '').trim();
  const className = String(payload.className || '').trim();
  const schoolYear = String(payload.schoolYear || '').trim();

  if (!fullName || !className || !schoolYear) {
    return { success: false, error: 'INVALID_INPUT', message: 'Vui lòng nhập đầy đủ Họ tên, Lớp và Năm học / Khóa (VD: 2023-2027).' };
  }

  const lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    const stuSheet = getSheet_(CONFIG.SHEETS.STUDENTS);
    ensureStudentsSchoolYearCol_(stuSheet);

    // Use getDisplayValues() so class names like "9/11" aren't read as Date objects
    const existingRows = stuSheet.getDataRange().getDisplayValues();
    const normName = normalizeTextKey_(fullName);
    const normClass = normalizeTextKey_(className);
    const normYear = normalizeTextKey_(schoolYear);
    const allowDuplicate = Boolean(payload.allowDuplicate);

    if (!allowDuplicate) {
      for (let i = 1; i < existingRows.length; i++) {
        const rowToken = String(existingRows[i][0] || '').trim();
        if (!rowToken) continue;
        const rowName = normalizeTextKey_(existingRows[i][1]);
        const rowClass = normalizeTextKey_(existingRows[i][2]);
        const rowStatus = String(existingRows[i][5] || 'ACTIVE').trim();
        const rowYear = normalizeTextKey_(existingRows[i][6]);

        if (rowName === normName && rowClass === normClass && (rowStatus === 'ACTIVE' || rowYear === normYear)) {
          return {
            success: false,
            error: 'DUPLICATE_STUDENT',
            existingToken: rowToken,
            message: 'Cảnh báo: Đã tồn tại học sinh "' + fullName + '" trong lớp "' + className + '" (Mã thẻ: ' + rowToken + ').'
          };
        }
      }
    }

    const studentToken = generateUniqueToken_(CONFIG.TOKEN_PREFIX.STUDENT, 6, stuSheet, 0);
    const twoFactorCode = generateMixed2FACode_(6); // 6 chars mixed [a-z] and [0-9]
    const twoFactorHash = sha256Hex(studentToken + ':' + twoFactorCode);
    const now = Date.now();

    // Format text columns as Plain Text '@' BEFORE writing so "9/11" never becomes a Date
    const nextRow = stuSheet.getLastRow() + 1;
    const targetRange = stuSheet.getRange(nextRow, 1, 1, 7);
    targetRange.setNumberFormats([['@', '@', '@', '@', '0', '@', '@']]);
    targetRange.setValues([[
      studentToken,
      fullName,
      className,
      twoFactorHash,
      now,
      'ACTIVE',
      schoolYear
    ]]);

    return {
      success: true,
      student: {
        studentToken: studentToken,
        fullName: fullName,
        className: className,
        schoolYear: schoolYear,
        twoFactorCode: twoFactorCode,
        createdAt: now
      }
    };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Returns student account counts grouped by schoolYear (cohort) for bulk management.
 */
function handleGetCohortSummary_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const stuSheet = getSheet_(CONFIG.SHEETS.STUDENTS);
  ensureStudentsSchoolYearCol_(stuSheet);
  const rows = stuSheet.getDataRange().getDisplayValues();
  const groups = {};
  const nameClassSeen = {};

  for (let i = 1; i < rows.length; i++) {
    const token = String(rows[i][0] || '').trim();
    if (!token) continue;
    const fullName = String(rows[i][1] || '').trim();
    const className = String(rows[i][2] || '').trim();
    const schoolYear = String(rows[i][6] || '').trim() || '(Chưa gắn năm học)';
    const status = String(rows[i][5] || 'ACTIVE').trim();

    if (!groups[schoolYear]) {
      groups[schoolYear] = { schoolYear: schoolYear, activeCount: 0, disabledCount: 0, totalCount: 0 };
    }
    groups[schoolYear].totalCount++;
    if (status === 'ACTIVE') {
      groups[schoolYear].activeCount++;
      const dupKey = normalizeTextKey_(fullName) + '||' + normalizeTextKey_(className);
      if (!nameClassSeen[dupKey]) {
        nameClassSeen[dupKey] = { fullName: fullName, className: className, tokens: [] };
      }
      nameClassSeen[dupKey].tokens.push(token);
    } else {
      groups[schoolYear].disabledCount++;
    }
  }

  const duplicates = [];
  Object.keys(nameClassSeen).forEach(function (k) {
    if (nameClassSeen[k].tokens.length > 1) {
      duplicates.push(nameClassSeen[k]);
    }
  });

  const cohorts = Object.keys(groups).sort().map(function (k) { return groups[k]; });
  return { success: true, cohorts: cohorts, duplicates: duplicates };
}

/**
 * Bulk disables or re-activates all student accounts belonging to a specific schoolYear.
 */
function handleBulkSetStudentStatusByYear_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const schoolYear = String(payload.schoolYear || '').trim();
  const targetStatus = String(payload.targetStatus || 'DISABLED').trim().toUpperCase();

  if (!schoolYear) {
    return { success: false, error: 'INVALID_INPUT', message: 'Vui lòng nhập hoặc chọn Năm học cần thao tác.' };
  }
  if (targetStatus !== 'DISABLED' && targetStatus !== 'ACTIVE') {
    return { success: false, error: 'INVALID_INPUT', message: 'Trạng thái mục tiêu phải là DISABLED hoặc ACTIVE.' };
  }

  const lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    const stuSheet = getSheet_(CONFIG.SHEETS.STUDENTS);
    ensureStudentsSchoolYearCol_(stuSheet);
    const rows = stuSheet.getDataRange().getDisplayValues();
    let updatedCount = 0;

    for (let i = 1; i < rows.length; i++) {
      const token = String(rows[i][0] || '').trim();
      if (!token) continue;
      const rowYear = String(rows[i][6] || '').trim();
      const currentStatus = String(rows[i][5] || 'ACTIVE').trim();

      if (rowYear === schoolYear && currentStatus !== targetStatus) {
        stuSheet.getRange(i + 1, 6).setValue(targetStatus);
        updatedCount++;
      }
    }

    const tgMsg = [
      targetStatus === 'DISABLED' ? '🔒 *VÔ HIỆU HÓA KHÓA HỌC SINH*' : '🔓 *KÍCH HOẠT LẠI KHÓA HỌC SINH*',
      '• Năm học / Khóa: *' + escapeMarkdown_(schoolYear) + '*',
      '• Số tài khoản cập nhật: *' + updatedCount + '*',
      '• Thời gian: ' + formatDateVN_(Date.now())
    ].join('\n');
    sendTelegramNotification_(tgMsg);

    return {
      success: true,
      schoolYear: schoolYear,
      targetStatus: targetStatus,
      updatedCount: updatedCount
    };
  } finally {
    lock.releaseLock();
  }
}

/**
 * Returns complete transaction history for Offline USB CSV Export.
 */
function handleExportAllLogs_(payload) {
  if (!validateAdminSession_(payload.adminSessionToken)) {
    return { success: false, error: 'UNAUTHORIZED', message: 'Phiên Thủ thư hết hạn hoặc không hợp lệ.' };
  }

  const txSheet = getSheet_(CONFIG.SHEETS.TRANSACTIONS);
  const rows = txSheet.getDataRange().getValues();
  const logs = [];

  for (let i = 1; i < rows.length; i++) {
    logs.push({
      txId: String(rows[i][0] || ''),
      studentToken: String(rows[i][1] || ''),
      studentName: String(rows[i][2] || ''),
      studentClass: String(rows[i][3] || ''),
      assetToken: String(rows[i][4] || ''),
      itemName: String(rows[i][5] || ''),
      status: String(rows[i][6] || ''),
      requestTime: rows[i][7] ? Number(rows[i][7]) : '',
      borrowTime: rows[i][8] ? Number(rows[i][8]) : '',
      returnTime: rows[i][9] ? Number(rows[i][9]) : '',
      notes: String(rows[i][10] || '')
    });
  }

  return { success: true, logs: logs };
}

/* ============================================================================
 * SMART 30-DAY POST-RETURN DATA RETENTION CRON JOB
 * ========================================================================== */

/**
 * Daily 1 AM Time-Driven Trigger:
 * Deletes rows ONLY where status === 'RETURNED' AND Date.now() - returnTime >= 30 days.
 * Active borrowings ('BORROWING') are retained INDEFINITELY.
 */
function autoDeleteOldLogs() {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(30000)) {
    return;
  }

  try {
    const txSheet = getSheet_(CONFIG.SHEETS.TRANSACTIONS);
    const rows = txSheet.getDataRange().getValues();
    const now = Date.now();
    const thirtyDaysMs = CONFIG.RETENTION_DAYS * 24 * 60 * 60 * 1000;
    let deletedCount = 0;

    // Iterate bottom-up so row deletions never shift lower indices
    for (let r = rows.length - 1; r >= 1; r--) {
      const status = String(rows[r][6] || '').trim();
      const returnTime = Number(rows[r][9] || 0);

      if (status === 'RETURNED' && returnTime > 0 && (now - returnTime) >= thirtyDaysMs) {
        txSheet.deleteRow(r + 1);
        deletedCount++;
      }
    }

    if (deletedCount > 0) {
      Logger.log('autoDeleteOldLogs purged ' + deletedCount + ' expired RETURNED rows (>= 30 days).');
    }
  } finally {
    lock.releaseLock();
  }
}

/* ============================================================================
 * SECURITY, TELEGRAM & SPREADSHEET UTILITIES
 * ========================================================================== */

function validateAdminSession_(token) {
  const clean = String(token || '').trim();
  if (!clean || clean.indexOf('AS-') !== 0) return false;
  const cached = CacheService.getScriptCache().get(clean);
  return Boolean(cached);
}

function validateStudentSession_(token) {
  const clean = String(token || '').trim();
  if (!clean || clean.indexOf('SS-') !== 0) return null;
  const cached = CacheService.getScriptCache().get(clean);
  if (!cached) return null;
  try {
    return JSON.parse(cached);
  } catch (e) {
    return null;
  }
}

function isRateLimited_(key) {
  const countStr = CacheService.getScriptCache().get(key);
  return Number(countStr || 0) >= CONFIG.RATE_LIMIT.MAX_ATTEMPTS;
}

function recordFailedAttempt_(key) {
  const cache = CacheService.getScriptCache();
  const current = Number(cache.get(key) || 0) + 1;
  cache.put(key, String(current), CONFIG.RATE_LIMIT.WINDOW_SEC);
}

function clearRateLimit_(key) {
  CacheService.getScriptCache().remove(key);
}

/**
 * Generates a mixed lowercase alphanumeric 2FA code guaranteed to contain both [a-z] and [0-9].
 */
function generateMixed2FACode_(length) {
  for (let attempt = 0; attempt < 50; attempt++) {
    const candidate = generateSecureRandomString(length);
    if (/[a-z]/.test(candidate) && /[0-9]/.test(candidate)) {
      return candidate;
    }
  }
  return 'a1' + generateSecureRandomString(Math.max(0, length - 2));
}

/**
 * Generates unbiased lowercase alphanumeric strings [a-z0-9] using SHA-256 over UUIDs.
 */
function generateSecureRandomString(length) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  const maxValidByte = Math.floor(256 / alphabet.length) * alphabet.length; // 252
  let result = '';

  while (result.length < length) {
    const seed = Utilities.getUuid() + '|' + Utilities.getUuid() + '|' + Date.now();
    const digest = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, seed);
    for (let i = 0; i < digest.length && result.length < length; i++) {
      const unsignedByte = digest[i] < 0 ? digest[i] + 256 : digest[i];
      if (unsignedByte < maxValidByte) {
        result += alphabet.charAt(unsignedByte % alphabet.length);
      }
    }
  }
  return result;
}

function generateUniqueToken_(prefix, randomLen, sheet, colIndex) {
  const rows = sheet.getDataRange().getValues();
  const existing = {};
  for (let i = 1; i < rows.length; i++) {
    existing[String(rows[i][colIndex] || '').trim()] = true;
  }
  for (let attempt = 0; attempt < 25; attempt++) {
    const candidate = prefix + generateSecureRandomString(randomLen);
    if (!existing[candidate]) return candidate;
  }
  throw new Error('Could not generate unique token.');
}

function sha256Hex(input) {
  const rawHash = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    String(input),
    Utilities.Charset.UTF_8
  );
  return rawHash.map(function (b) {
    const unsigned = b < 0 ? b + 256 : b;
    return ('0' + unsigned.toString(16)).slice(-2);
  }).join('');
}

function constantTimeEquals_(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function sendTelegramNotification_(markdownText) {
  try {
    const props = PropertiesService.getScriptProperties();
    const botToken = String(props.getProperty(CONFIG.PROP_KEYS.TELEGRAM_BOT_TOKEN) || '').trim();
    const chatId = String(props.getProperty(CONFIG.PROP_KEYS.TELEGRAM_CHAT_ID) || '').trim();
    if (!botToken || !chatId) return;

    const url = 'https://api.telegram.org/bot' + encodeURIComponent(botToken) + '/sendMessage';
    UrlFetchApp.fetch(url, {
      method: 'post',
      contentType: 'application/json',
      muteHttpExceptions: true,
      payload: JSON.stringify({
        chat_id: chatId,
        text: markdownText,
        parse_mode: 'Markdown'
      })
    });
  } catch (err) {
    Logger.log('Telegram notification failed: ' + err.message);
  }
}

function getSpreadsheet_() {
  const active = SpreadsheetApp.getActiveSpreadsheet();
  if (active) return active;
  const ssId = PropertiesService.getScriptProperties().getProperty(CONFIG.PROP_KEYS.SPREADSHEET_ID);
  if (!ssId) {
    throw new Error('Spreadsheet ID not found. Run setupSystem() from a bound Google Sheet.');
  }
  return SpreadsheetApp.openById(ssId);
}

function getSheet_(name) {
  const ss = getSpreadsheet_();
  let sheet = ss.getSheetByName(name);
  if (!sheet) {
    ensureSchema_();
    sheet = ss.getSheetByName(name);
  }
  return sheet;
}

function ensureStudentsSchoolYearCol_(sheet) {
  if (sheet && sheet.getLastRow() >= 1 && sheet.getLastColumn() < 7) {
    sheet.getRange(1, 7).setValue('schoolYear');
  }
}

function ensureSchema_() {
  const ss = getSpreadsheet_();
  const definitions = [
    {
      name: CONFIG.SHEETS.STUDENTS,
      headers: ['studentToken', 'fullName', 'className', 'twoFactorHash', 'createdAt', 'status', 'schoolYear']
    },
    {
      name: CONFIG.SHEETS.INVENTORY,
      headers: ['assetToken', 'itemName', 'category', 'totalQty', 'availableQty', 'updatedAt']
    },
    {
      name: CONFIG.SHEETS.TRANSACTIONS,
      headers: [
        'txId', 'studentToken', 'studentName', 'studentClass',
        'assetToken', 'itemName', 'status', 'requestTime',
        'borrowTime', 'returnTime', 'notes'
      ]
    }
  ];

  definitions.forEach(function (def) {
    let sheet = ss.getSheetByName(def.name);
    if (!sheet) {
      sheet = ss.insertSheet(def.name);
      sheet.appendRow(def.headers);
      sheet.setFrozenRows(1);
    } else if (sheet.getLastRow() === 0) {
      sheet.appendRow(def.headers);
      sheet.setFrozenRows(1);
    } else if (def.name === CONFIG.SHEETS.STUDENTS) {
      ensureStudentsSchoolYearCol_(sheet);
    }
  });
}

function formatDateVN_(epochMs) {
  return Utilities.formatDate(new Date(epochMs), 'Asia/Ho_Chi_Minh', 'dd/MM/yyyy HH:mm:ss');
}

function normalizeTextKey_(str) {
  return String(str || '').trim().replace(/\s+/g, ' ').toLowerCase();
}

function escapeMarkdown_(str) {
  return String(str || '').replace(/([_*`\[\]])/g, '\\$1');
}

function jsonResponse_(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
