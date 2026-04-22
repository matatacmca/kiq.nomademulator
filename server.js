/**
 * Nomad EFT Emulator Server
 * -------------------------
 * K8T-17056 - Test tool for the enhanced fatal Nomad error display.
 *
 * This emulator simulates the Nomad EFT transaction lifecycle so developers
 * can trigger specific error codes and verify the IQPOSWarning UI shows the
 * correct error code, mnemonic, description, till number, and timestamp.
 *
 * Usage:
 *   cd tools/nomad-emulator
 *   npm install
 *   npm start
 *
 * Then open http://localhost:3001 in a browser.
 *
 * The emulator provides:
 *   1. A web dashboard to configure which error to inject and at which step
 *   2. A TCP socket server on port 5301 that mimics Nomad's agproxy protocol
 *   3. A REST API for programmatic control
 */

const express = require('express');
const net = require('net');
const path = require('path');

const app = express();
const HTTP_PORT = 3001;
const NOMAD_TCP_PORT = 5301;       // Legacy agproxy.dll
const POSABILITY_TCP_PORT = 5302;  // Nomad POSability socket service

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Log non-GET JSON replies to console
app.use((req, res, next) => {
  const originalJson = res.json.bind(res);
  res.json = (body) => {
    if (req.method !== 'GET') {
      console.log(`[Reply] ${req.method} ${req.path} ->`, JSON.stringify(body));
    }
    return originalJson(body);
  };
  next();
});

// ─── Error Code Registry (mirrors NomadErrorInfo.pas) ────────────────────────

const FT_BASE_RC = 32000;
const OVERRIDE_BASE_RC = 21000;

const ERROR_CODES = [
  { code: 0,                   mnemonic: 'FT_OK',                          description: 'Success - no error.' },
  { code: FT_BASE_RC + 1,     mnemonic: 'FT_ALREADY_REVERSED',            description: 'The transaction has already been reversed.' },
  { code: FT_BASE_RC + 2,     mnemonic: 'FT_CALL',                        description: 'The issuer requires a voice authorisation call.' },
  { code: FT_BASE_RC + 3,     mnemonic: 'FT_CARD_BLOCKED',                description: 'The card has been blocked by the issuer.' },
  { code: FT_BASE_RC + 4,     mnemonic: 'FT_CARD_UNREADABLE',             description: 'The card could not be read. Check for damage or dirt.' },
  { code: FT_BASE_RC + 5,     mnemonic: 'FT_CARD_EXPIRED',                description: 'The card has expired.' },
  { code: FT_BASE_RC + 6,     mnemonic: 'FT_CARD_DISALLOWED',             description: 'This card type is not allowed for the requested transaction.' },
  { code: FT_BASE_RC + 7,     mnemonic: 'FT_CARD_JUST_USED',              description: 'The card was used very recently. Please wait before retrying.' },
  { code: FT_BASE_RC + 8,     mnemonic: 'FT_CARD_TOO_NEW',                description: 'The card is too new to be used for this transaction.' },
  { code: FT_BASE_RC + 9,     mnemonic: 'FT_CHEQUES_DISHONOURED',         description: 'Previous cheques on this account have been dishonoured.' },
  { code: FT_BASE_RC + 10,    mnemonic: 'FT_EXTERNAL_BREAK',              description: 'The customer has cancelled the transaction on the pin pad.' },
  { code: FT_BASE_RC + 11,    mnemonic: 'FT_DECLINED',                    description: 'The transaction has been declined by the issuer.' },
  { code: FT_BASE_RC + 12,    mnemonic: 'FT_FUNCTION_DISALLOWED',         description: 'The requested function is not allowed for this card or terminal.' },
  { code: FT_BASE_RC + 13,    mnemonic: 'FT_HOLD_AND_CALL',               description: 'Retain the card and call the issuer for authorisation.' },
  { code: FT_BASE_RC + 14,    mnemonic: 'FT_REMOTE_TERMINATION',          description: 'The remote host has terminated the connection.' },
  { code: FT_BASE_RC + 15,    mnemonic: 'FT_INSUFFICIENT_FUNDS',          description: 'Insufficient funds available on the card or account.' },
  { code: FT_BASE_RC + 16,    mnemonic: 'FT_IDENTIFICATION_REQUIRED',     description: 'Additional identification is required for this transaction.' },
  { code: FT_BASE_RC + 17,    mnemonic: 'FT_INVALID_ACCOUNT',             description: 'The account specified is invalid.' },
  { code: FT_BASE_RC + 18,    mnemonic: 'FT_INVALID_ACCOUNT_NUMBER',      description: 'The account number provided is invalid.' },
  { code: FT_BASE_RC + 19,    mnemonic: 'FT_INVALID_AMOUNT',              description: 'The transaction amount is invalid.' },
  { code: FT_BASE_RC + 20,    mnemonic: 'FT_INVALID_ARGUMENT',            description: 'An invalid argument was supplied to Nomad.' },
  { code: FT_BASE_RC + 21,    mnemonic: 'FT_INVALID_AUTH_CODE',           description: 'The authorisation code provided is invalid.' },
  { code: FT_BASE_RC + 22,    mnemonic: 'FT_INVALID_BANK_CODE',           description: 'The bank code is not recognised.' },
  { code: FT_BASE_RC + 23,    mnemonic: 'FT_INVALID_CARD',                description: 'The card presented is invalid.' },
  { code: FT_BASE_RC + 24,    mnemonic: 'FT_INVALID_CARD_NUMBER',         description: 'The card number is invalid.' },
  { code: FT_BASE_RC + 25,    mnemonic: 'FT_INVALID_CHEQUE_NUMBER',       description: 'The cheque number provided is invalid.' },
  { code: FT_BASE_RC + 26,    mnemonic: 'FT_INVALID_DATE',                description: 'An invalid date was supplied.' },
  { code: FT_BASE_RC + 27,    mnemonic: 'FT_INVALID_EXPIRY_DATE',         description: 'The card expiry date is invalid.' },
  { code: FT_BASE_RC + 28,    mnemonic: 'FT_INVALID_HANDLE',              description: 'The supplied transaction handle does not identify an active transaction.' },
  { code: FT_BASE_RC + 29,    mnemonic: 'FT_INVALID_ITEM_CODE',           description: 'The item code is not valid.' },
  { code: FT_BASE_RC + 30,    mnemonic: 'FT_INVALID_NAME',                description: 'The name provided is invalid.' },
  { code: FT_BASE_RC + 31,    mnemonic: 'FT_INVALID_ODOMETER',            description: 'The odometer reading is invalid.' },
  { code: FT_BASE_RC + 32,    mnemonic: 'FT_INVALID_PERIOD',              description: 'The period specified is invalid.' },
  { code: FT_BASE_RC + 33,    mnemonic: 'FT_INVALID_QUANTITY',            description: 'The quantity specified is invalid.' },
  { code: FT_BASE_RC + 34,    mnemonic: 'FT_INVALID_SEQUENCE',            description: 'The operation was called out of sequence.' },
  { code: FT_BASE_RC + 35,    mnemonic: 'FT_INVALID_TIMEOUT',             description: 'The timeout value specified is invalid.' },
  { code: FT_BASE_RC + 36,    mnemonic: 'FT_LIMIT_EXCEEDED',              description: 'The available limit on the consumer\'s card or account has been exceeded.' },
  { code: FT_BASE_RC + 37,    mnemonic: 'FT_NO_READER_PRESENT',           description: 'No card reader was detected. Please check the device connection.' },
  { code: FT_BASE_RC + 38,    mnemonic: 'FT_NOT_NOW',                     description: 'The operation cannot be performed at this time. Please try again later.' },
  { code: FT_BASE_RC + 39,    mnemonic: 'FT_ORIGINAL_CARD_UNAVAILABLE',   description: 'The original card used for this transaction is not available.' },
  { code: FT_BASE_RC + 40,    mnemonic: 'FT_OVERFLOW_WARNING',            description: 'A data overflow has occurred.' },
  { code: FT_BASE_RC + 41,    mnemonic: 'FT_OVERRIDE_REJECTED',           description: 'The override request has been rejected.' },
  { code: FT_BASE_RC + 42,    mnemonic: 'FT_OVERRIDE_REQUIRED',           description: 'An override is required to continue this transaction.' },
  { code: FT_BASE_RC + 43,    mnemonic: 'FT_PIN_RETRIES_EXCEEDED',        description: 'The maximum number of PIN entry attempts has been exceeded.' },
  { code: FT_BASE_RC + 44,    mnemonic: 'FT_READER_BUSY',                 description: 'The card reader is currently busy with another operation.' },
  { code: FT_BASE_RC + 45,    mnemonic: 'FT_READER_ERROR',                description: 'An error occurred with the card reader.' },
  { code: FT_BASE_RC + 46,    mnemonic: 'FT_READER_TIMEOUT',              description: 'The card reader timed out waiting for input.' },
  { code: FT_BASE_RC + 47,    mnemonic: 'FT_REPORTED_LOST',               description: 'The card has been reported lost.' },
  { code: FT_BASE_RC + 48,    mnemonic: 'FT_REPORTED_STOLEN',             description: 'The card has been reported stolen.' },
  { code: FT_BASE_RC + 49,    mnemonic: 'FT_REPORTED_LOST_OR_STOLEN',     description: 'The card has been reported lost or stolen.' },
  { code: FT_BASE_RC + 50,    mnemonic: 'FT_RETRY',                       description: 'A temporary error occurred. Please retry the transaction.' },
  { code: FT_BASE_RC + 51,    mnemonic: 'FT_SUBSYSTEM_FAILURE',           description: 'An internal Nomad error has occurred. This could indicate an invalid configuration, missing or damaged system files, network blackouts, or insufficient disk space. Please call the system administrator.' },
  { code: FT_BASE_RC + 52,    mnemonic: 'FT_TOO_MANY_ENTRIES',            description: 'Too many entries have been submitted.' },
  { code: FT_BASE_RC + 53,    mnemonic: 'FT_UNINITIALISED',               description: 'The Nomad subsystem has not been initialised.' },
  { code: FT_BASE_RC + 54,    mnemonic: 'FT_UNSUPPORTED',                 description: 'The requested operation is not supported.' },
  { code: FT_BASE_RC + 55,    mnemonic: 'FT_CARD_FAULT',                  description: 'A fault was detected on the card.' },
  { code: FT_BASE_RC + 56,    mnemonic: 'FT_INVALID_PIN',                 description: 'The PIN entered is incorrect.' },
  { code: FT_BASE_RC + 57,    mnemonic: 'FT_UNRECOGNISED_TOKEN',          description: 'The token presented is not recognised.' },
  { code: FT_BASE_RC + 58,    mnemonic: 'FT_DUPLICATE_TRANSACTION',       description: 'A duplicate transaction was detected.' },
  { code: FT_BASE_RC + 59,    mnemonic: 'FT_NO_MATCH_FOUND',              description: 'No matching record was found.' },
  { code: FT_BASE_RC + 60,    mnemonic: 'FT_NOT_CONFIGURED',              description: 'The Nomad subsystem is not configured for this operation.' },
  { code: FT_BASE_RC + 61,    mnemonic: 'FT_UNDER_MINIMUM_LIMIT',         description: 'The amount is below the minimum allowed limit.' },
  { code: FT_BASE_RC + 62,    mnemonic: 'FT_OVER_MAXIMUM_LIMIT',          description: 'The amount exceeds the maximum allowed limit.' },
  { code: FT_BASE_RC + 63,    mnemonic: 'FT_HOST_TIMEOUT',                description: 'The host did not respond in time. Please check network connectivity.' },
  { code: FT_BASE_RC + 64,    mnemonic: 'FT_IGNORED',                     description: 'The request was ignored by the Nomad subsystem.' },
  { code: FT_BASE_RC + 65,    mnemonic: 'FT_UNIQUE_NUMBER_REQUIRED',      description: 'A unique number is required for this transaction.' },
  { code: FT_BASE_RC + 66,    mnemonic: 'FT_INVALID_IDENTIFICATION',      description: 'The identification provided is invalid.' },
  { code: FT_BASE_RC + 67,    mnemonic: 'FT_SUSPECTED_FRAUD',             description: 'Suspected fraudulent activity has been detected.' },
  { code: FT_BASE_RC + 68,    mnemonic: 'FT_DOCUMENT_PRINT_FAILED',       description: 'The document could not be printed.' },
  { code: FT_BASE_RC + 69,    mnemonic: 'FT_CALLBACK_FUNCTION_FAILED',    description: 'An internal callback function failed.' },
  { code: FT_BASE_RC + 70,    mnemonic: 'FT_TERMINAL_LOCKED',             description: 'The terminal is currently locked.' },
  { code: FT_BASE_RC + 71,    mnemonic: 'FT_NO_STOCK',                    description: 'The requested item is out of stock.' },
  { code: FT_BASE_RC + 72,    mnemonic: 'FT_SERVER_UNAVAILABLE',          description: 'The Nomad server is unavailable. Please check network connectivity and that the Nomad server is running.' },
  { code: FT_BASE_RC + 73,    mnemonic: 'FT_COMMS_INVALID_ARGUMENT',      description: 'An invalid communication argument was provided.' },
  { code: FT_BASE_RC + 74,    mnemonic: 'FT_COMMS_INVALID_REQUEST',       description: 'An invalid communication request was made.' },
  { code: FT_BASE_RC + 75,    mnemonic: 'FT_COMMS_ALREADY_IN_USE',        description: 'The communication channel is already in use.' },
  { code: FT_BASE_RC + 76,    mnemonic: 'FT_COMMS_UNINITIALISED',         description: 'The communication subsystem has not been initialised.' },
  { code: FT_BASE_RC + 77,    mnemonic: 'FT_COMMS_TIMEOUT',               description: 'The communication timed out.' },
  { code: FT_BASE_RC + 78,    mnemonic: 'FT_COMMS_CLOSED',                description: 'The communication channel has been closed.' },
  { code: FT_BASE_RC + 79,    mnemonic: 'FT_COMMS_FLOW_CONTROL_ACTIVE',   description: 'Communication flow control is active; data cannot be sent.' },
  { code: FT_BASE_RC + 80,    mnemonic: 'FT_COMMS_NOT_OPEN',              description: 'The communication channel is not open.' },
  { code: FT_BASE_RC + 81,    mnemonic: 'FT_COMMS_BYTE_NOT_FOUND',        description: 'An expected byte was not found in the communication stream.' },
  { code: FT_BASE_RC + 82,    mnemonic: 'FT_COMMS_BUFFER_OVERFLOW',       description: 'The communication buffer has overflowed.' },
  { code: FT_BASE_RC + 83,    mnemonic: 'FT_COMMS_INVALID_STATE',         description: 'The communication channel is in an invalid state.' },
  { code: FT_BASE_RC + 84,    mnemonic: 'FT_COMMS_REMOTE_TERMINATION',    description: 'The remote end terminated the communication.' },
];

// Build lookup map
const errorByCode = new Map();
ERROR_CODES.forEach(e => errorByCode.set(e.code, e));

function lookupError(code) {
  return errorByCode.get(code) || {
    code,
    mnemonic: 'UNKNOWN_ERROR',
    description: `Unrecognised Nomad error (code ${code}). Contact the system administrator.`
  };
}

// ─── Emulator State ──────────────────────────────────────────────────────────

// The "scenario" controls what happens on the next transaction flow.
let emulatorState = {
  // Which API step should fail. Options:
  //   'none'              - all calls succeed (happy path)
  //   'in_add_invoice'    - fail on invoice creation
  //   'gf_set_till'       - fail on set till
  //   'ft_set_purchase_amount' - fail on setting amount
  //   'gf_get_token_details'   - fail on card read
  //   'ft4_commit_transaction' - fail on commit
  //   'gf_confirm'        - fail on confirm (most common fatal path)
  failAtStep: 'none',

  // Which error code to return (default: FT_SUBSYSTEM_FAILURE)
  errorCode: FT_BASE_RC + 51,

  // Simulated till number (for display reference)
  tillNumber: 16,

  // Transaction log
  transactions: [],

  // Auto-increment handle counter
  nextHandle: 41660,
};

// ─── Transaction Tracking ────────────────────────────────────────────────────

function logTransaction(func, handle, rc) {
  const entry = {
    timestamp: new Date().toISOString(),
    function: func,
    handle,
    rc,
    rcMnemonic: lookupError(rc).mnemonic,
  };
  emulatorState.transactions.unshift(entry);
  // Keep last 200
  if (emulatorState.transactions.length > 200) {
    emulatorState.transactions.length = 200;
  }
  return entry;
}

function shouldFail(step) {
  return emulatorState.failAtStep === step;
}

function getFailRC() {
  return emulatorState.errorCode;
}

// ─── REST API (emulates agproxy.dll function calls) ──────────────────────────

// The Delphi app talks to agproxy.dll which talks to the Nomad server.
// This REST API lets a test harness drive the same flow over HTTP for
// integration testing of the K8T-17056 error display.

app.post('/api/in_add_invoice', (req, res) => {
  const handle = emulatorState.nextHandle++;
  if (shouldFail('in_add_invoice')) {
    const rc = getFailRC();
    logTransaction('in_add_invoice', handle, rc);
    return res.json({ rc, handle: 0 });
  }
  logTransaction('in_add_invoice', handle, 0);
  res.json({ rc: 0, handle });
});

app.post('/api/gf_set_cashier', (req, res) => {
  const { handle } = req.body;
  logTransaction('gf_set_cashier', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/gf_set_till', (req, res) => {
  const { handle, till } = req.body;
  if (shouldFail('gf_set_till')) {
    const rc = getFailRC();
    logTransaction('gf_set_till', handle, rc);
    return res.json({ rc });
  }
  logTransaction('gf_set_till', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/gf_set_line_of_business', (req, res) => {
  const { handle } = req.body;
  logTransaction('gf_set_line_of_business', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/gf_set_subtenant', (req, res) => {
  const { handle } = req.body;
  logTransaction('gf_set_subtenant', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/gf_set_workstation', (req, res) => {
  const { handle } = req.body;
  logTransaction('gf_set_workstation', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/ft_set_purchase_amount', (req, res) => {
  const { handle, amount } = req.body;
  if (shouldFail('ft_set_purchase_amount')) {
    const rc = getFailRC();
    logTransaction('ft_set_purchase_amount', handle, rc);
    return res.json({ rc });
  }
  logTransaction('ft_set_purchase_amount', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/gf_get_token_details', (req, res) => {
  const { handle } = req.body;
  if (shouldFail('gf_get_token_details')) {
    const rc = getFailRC();
    logTransaction('gf_get_token_details', handle, rc);
    return res.json({ rc });
  }
  logTransaction('gf_get_token_details', handle, 0);
  res.json({
    rc: 0,
    pan_number: '************1234',
    holders_name: 'TEST CARDHOLDER',
    token_type: 0,  // FT_MAGSTRIPE_TOKEN
    tender_type: 0, // FT_CREDITCARD
    account_type: 0 // FT_DEFAULT_ACCOUNT
  });
});

app.post('/api/ft_set_skim_validation', (req, res) => {
  const { handle } = req.body;
  logTransaction('ft_set_skim_validation', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/ft4_commit_transaction', (req, res) => {
  const { handle } = req.body;
  if (shouldFail('ft4_commit_transaction')) {
    const rc = getFailRC();
    logTransaction('ft4_commit_transaction', handle, rc);
    return res.json({ rc });
  }
  logTransaction('ft4_commit_transaction', handle, 0);
  res.json({
    rc: 0,
    signature_required: 0,
    authorisation_code: 'AUTH' + Math.floor(Math.random() * 100000),
    transaction_key: 'TK' + Date.now(),
    supplementary_data: '',
  });
});

app.post('/api/gf_confirm', (req, res) => {
  const { handle } = req.body;
  if (shouldFail('gf_confirm')) {
    const rc = getFailRC();
    logTransaction('gf_confirm', handle, rc);
    return res.json({ rc });
  }
  logTransaction('gf_confirm', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/in_commit_invoice', (req, res) => {
  const { handle } = req.body;
  logTransaction('in_commit_invoice', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/in_delete_invoice', (req, res) => {
  const { handle } = req.body;
  logTransaction('in_delete_invoice', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/ft_abort_transaction', (req, res) => {
  const { handle } = req.body;
  logTransaction('ft_abort_transaction', handle, 0);
  res.json({ rc: 0 });
});

app.post('/api/gf2_translate_rc', (req, res) => {
  const { rc } = req.body;
  const info = lookupError(rc);
  logTransaction('gf2_translate_rc', 0, rc);
  res.json({ rc: 0, translation: info.mnemonic });
});

app.post('/api/gf_print', (req, res) => {
  const { handle } = req.body;
  logTransaction('gf_print', handle, 0);
  res.json({
    rc: 0,
    print_data: '--- EMULATOR SLIP ---\nTest Transaction\n--- END ---',
    lines: 3,
    receipt_count: 1,
  });
});

// ─── Emulator Control API ────────────────────────────────────────────────────

app.get('/api/state', (req, res) => {
  res.json({
    failAtStep: emulatorState.failAtStep,
    errorCode: emulatorState.errorCode,
    errorInfo: lookupError(emulatorState.errorCode),
    tillNumber: emulatorState.tillNumber,
    transactionCount: emulatorState.transactions.length,
  });
});

app.post('/api/configure', (req, res) => {
  const { failAtStep, errorCode, tillNumber } = req.body;
  if (failAtStep !== undefined) emulatorState.failAtStep = failAtStep;
  if (errorCode !== undefined) emulatorState.errorCode = parseInt(errorCode, 10);
  if (tillNumber !== undefined) emulatorState.tillNumber = parseInt(tillNumber, 10);

  console.log(`[Config] failAtStep=${emulatorState.failAtStep} errorCode=${emulatorState.errorCode} till=${emulatorState.tillNumber}`);
  res.json({
    status: 'ok',
    failAtStep: emulatorState.failAtStep,
    errorCode: emulatorState.errorCode,
    errorInfo: lookupError(emulatorState.errorCode),
    tillNumber: emulatorState.tillNumber,
  });
});

app.post('/api/reset', (req, res) => {
  emulatorState.failAtStep = 'none';
  emulatorState.errorCode = FT_BASE_RC + 51;
  emulatorState.transactions = [];
  console.log('[Config] Reset to defaults');
  res.json({ status: 'ok' });
});

app.get('/api/transactions', (req, res) => {
  const limit = parseInt(req.query.limit, 10) || 50;
  res.json(emulatorState.transactions.slice(0, limit));
});

app.get('/api/errors', (req, res) => {
  res.json(ERROR_CODES.filter(e => e.code !== 0));
});

// ─── Run a full transaction scenario via REST ────────────────────────────────

app.post('/api/run-scenario', async (req, res) => {
  const till = req.body.till || emulatorState.tillNumber;
  const amount = req.body.amount || 10000; // R100.00 in cents
  const cashier = req.body.cashier || 'CASHIER1';

  const steps = [];
  let currentHandle = 0;
  let failed = false;
  let failedStep = '';
  let failedRC = 0;

  function step(name, fn) {
    if (failed) return;
    const result = fn();
    steps.push({ name, ...result });
    if (result.rc !== 0) {
      failed = true;
      failedStep = name;
      failedRC = result.rc;
    }
  }

  // 1. in_add_invoice
  step('in_add_invoice', () => {
    if (shouldFail('in_add_invoice')) {
      const rc = getFailRC();
      logTransaction('in_add_invoice', 0, rc);
      return { rc, handle: 0 };
    }
    currentHandle = emulatorState.nextHandle++;
    logTransaction('in_add_invoice', currentHandle, 0);
    return { rc: 0, handle: currentHandle };
  });

  // 2. set_cashier
  step('gf_set_cashier', () => {
    logTransaction('gf_set_cashier', currentHandle, 0);
    return { rc: 0 };
  });

  // 3. gf_set_till
  step('gf_set_till', () => {
    if (shouldFail('gf_set_till')) {
      const rc = getFailRC();
      logTransaction('gf_set_till', currentHandle, rc);
      return { rc };
    }
    logTransaction('gf_set_till', currentHandle, 0);
    return { rc: 0 };
  });

  // 4. ft_set_purchase_amount
  step('ft_set_purchase_amount', () => {
    if (shouldFail('ft_set_purchase_amount')) {
      const rc = getFailRC();
      logTransaction('ft_set_purchase_amount', currentHandle, rc);
      return { rc };
    }
    logTransaction('ft_set_purchase_amount', currentHandle, 0);
    return { rc: 0 };
  });

  // 5. gf_get_token_details
  step('gf_get_token_details', () => {
    if (shouldFail('gf_get_token_details')) {
      const rc = getFailRC();
      logTransaction('gf_get_token_details', currentHandle, rc);
      return { rc };
    }
    logTransaction('gf_get_token_details', currentHandle, 0);
    return { rc: 0, pan: '************1234' };
  });

  // 6. ft_set_skim_validation
  step('ft_set_skim_validation', () => {
    logTransaction('ft_set_skim_validation', currentHandle, 0);
    return { rc: 0 };
  });

  // 7. ft4_commit_transaction
  step('ft4_commit_transaction', () => {
    if (shouldFail('ft4_commit_transaction')) {
      const rc = getFailRC();
      logTransaction('ft4_commit_transaction', currentHandle, rc);
      return { rc };
    }
    logTransaction('ft4_commit_transaction', currentHandle, 0);
    return { rc: 0, auth_code: 'AUTH' + Math.floor(Math.random() * 100000) };
  });

  // 8. gf_confirm
  step('gf_confirm', () => {
    if (shouldFail('gf_confirm')) {
      const rc = getFailRC();
      logTransaction('gf_confirm', currentHandle, rc);
      return { rc };
    }
    logTransaction('gf_confirm', currentHandle, 0);
    return { rc: 0 };
  });

  const errorInfo = failed ? lookupError(failedRC) : null;
  const now = new Date();

  res.json({
    success: !failed,
    steps,
    handle: currentHandle,
    till,
    timestamp: now.toISOString(),
    ...(failed ? {
      error: {
        step: failedStep,
        code: failedRC,
        mnemonic: errorInfo.mnemonic,
        description: errorInfo.description,
        // This is exactly what K8T-17056 displays on the fatal error screen:
        fatalDisplay: {
          mainMessage: 'A Fatal EFT / Service Item Error has occurred and the current Sale will now be Cancelled. Please discard any EFT Vouchers printed for this sale',
          errorCode: failedRC,
          mnemonic: errorInfo.mnemonic,
          description: errorInfo.description,
          timestamp: `${now.getDate().toString().padStart(2,'0')}/${(now.getMonth()+1).toString().padStart(2,'0')}/${now.getFullYear()} ${now.getHours().toString().padStart(2,'0')}:${now.getMinutes().toString().padStart(2,'0')}`,
          tillNumber: till,
        }
      }
    } : {}),
  });
});

// ─── Web Dashboard (served as inline HTML) ───────────────────────────────────

app.get('/', (req, res) => {
  res.send(getDashboardHTML());
});

// ─── Start Servers ───────────────────────────────────────────────────────────

app.listen(HTTP_PORT, () => {
  console.log(`\n=== Nomad EFT Emulator ===`);
  console.log(`Dashboard:    http://localhost:${HTTP_PORT}`);
  console.log(`REST API:     http://localhost:${HTTP_PORT}/api/`);
  console.log(`POSability:   http://localhost:${HTTP_PORT}/api/posability/state`);
  console.log(`\nLegacy Nomad (agproxy.dll): TCP port ${NOMAD_TCP_PORT}`);
  console.log(`Nomad POSability:          TCP port ${POSABILITY_TCP_PORT}`);
  console.log(`  -> Set SocketServiceSetup: Host=127.0.0.1 Port=${POSABILITY_TCP_PORT}`);
  console.log(`\nReady for testing K8T-17056 fatal error display.\n`);
});

// ─── Nomad POSability Response Codes ─────────────────────────────────────────

const POSABILITY_ERRORS = {
  '00':  'SUCCESS',
  '101': 'ERR INVALID REQUEST',
  '102': 'ERR INVALID TERMINAL',
  '103': 'ERR INVALID TRANSACTION',
  '104': 'ERR TRANSACTION ALREADY IN PROGRESS',
  '105': 'ERR PLEASE DO SETTLEMENT',
  '106': 'ERR PLEASE DO DOWNLOAD',
  '107': 'ERR INVALID INVOICE',
  '109': 'ERR DEVICE ID MISMATCH',
  '110': 'ERR PLEASE CHECK THE CONFIGURATION FOR OFFLINE',
  '111': 'ERR PLEASE DO LOGIN',
  '112': 'ERR TRANSACTION NOT ALLOWED BY TERMINAL',
  '113': 'ERR DUAL AMOUNT EMPTY',
  '114': 'ERR DUAL AMOUNT MISMATCH',
  '115': 'ERR PURCHASE WITH TIP NOT ALLOWED BY TERMINAL',
  '116': 'ERR TIP PERCENT EXCEEDS PURCHASE AMOUNT',
  '117': 'ERR TRANSACTION LIMIT EXCEEDED',
  '118': 'ERR CARD NOT SUPPORTED',
  '119': 'ERR PAN LENGTH MISMATCH',
  '120': 'ERR MOD 10 FAILED',
  '121': 'ERR ISSUER NOT AVAILABLE',
  '122': 'ERR EXP DATE VALIDATION FAILED',
  '123': 'ERR TRANSACTION NOT ALLOWED BY ISSUER',
  '124': 'ERR CARD DATA EMPTY',
  '125': 'ERR ACCOUNT TYPE EMPTY',
  '126': 'ERR TCT EMPTY',
  '127': 'ERR LIMIT EMPTY',
  '128': 'ERR EMI CHECK EMPTY',
  '129': 'ERR EMI DATA EMPTY',
  '130': 'ERR PED DISPLAY',
  '131': 'ERR PED NOT CONNECTED',
  '132': 'ERR SUPERVISOR PWD MISMATCH',
  '133': 'ERR SUPERVISOR PWD LENGTH MISMATCH',
  '134': 'ERR TERMINAL CAPABILITY MANUAL',
  '135': 'ERR TERMINAL CAPABILITY SWIPE',
  '136': 'ERR TERMINAL CAPABILITY EMV',
  '137': 'ERR EXP DATE EMPTY',
  '138': 'ERR INVALID EXPIRY DATE',
  '139': 'ERR INVALID CASHBACK AMOUNT',
  '140': 'ERR HOST DOWN',
  '141': 'ERR NO SERV CODE',
};

// POSability emulator state (separate from legacy Nomad)
let posabilityState = {
  // 'none' = success, or a response code like '101', '140', etc.
  failWithCode: 'none',
  transactionCounter: 1000,
};

// ─── REST API for POSability emulator control ────────────────────────────────

app.get('/api/posability/state', (req, res) => {
  res.json({
    failWithCode: posabilityState.failWithCode,
    description: posabilityState.failWithCode === 'none' ? 'Happy path (00 SUCCESS)' : (POSABILITY_ERRORS[posabilityState.failWithCode] || 'Unknown code'),
  });
});

app.post('/api/posability/configure', (req, res) => {
  const { failWithCode } = req.body;
  if (failWithCode !== undefined) posabilityState.failWithCode = failWithCode;
  console.log(`[POSability Config] failWithCode=${posabilityState.failWithCode}`);
  res.json({
    status: 'ok',
    failWithCode: posabilityState.failWithCode,
    description: posabilityState.failWithCode === 'none' ? 'Happy path (00 SUCCESS)' : (POSABILITY_ERRORS[posabilityState.failWithCode] || 'Unknown code'),
  });
});

app.get('/api/posability/errors', (req, res) => {
  res.json(Object.entries(POSABILITY_ERRORS).map(([code, desc]) => ({ code, description: desc })));
});

/**
 * Build a pipe-delimited Nomad POSability response string.
 *
 * Response format (indices match Delphi 1-based Lmtrs[] after SplitResponse on '|'):
 *   [0]  Resp                        -> Lmtrs[1]
 *   [1]  TransactionCode (echo)      -> Lmtrs[2]
 *   [2]  ResponseCode ('00'=success) -> Lmtrs[3]
 *   [3]  Description                 -> Lmtrs[4]
 *   [4]  TerminalID                  -> Lmtrs[5]
 *   [5]  DeviceID                    -> Lmtrs[6]
 *   [6]  Amount (refund amount)      -> Lmtrs[7]
 *   [7]  Amount2                     -> Lmtrs[8]
 *   [8]  Amount (purchase)           -> Lmtrs[9]
 *   [9]  SalesReference              -> Lmtrs[10]
 *   [10] (unused)                    -> Lmtrs[11]
 *   [11] (unused)                    -> Lmtrs[12]
 *   [12] MerchantID                  -> Lmtrs[13]
 *   [13] MerchantName                -> Lmtrs[14]
 *   [14] MerchantAddress             -> Lmtrs[15]
 *   [15] CardNumber (masked)         -> Lmtrs[16]
 *   [16] CardExpiry                  -> Lmtrs[17]
 *   [17] (unused)                    -> Lmtrs[18]
 *   [18] Batch                       -> Lmtrs[19]
 *   [19] ApprovalCode                -> Lmtrs[20]
 *   [20] RetailerRef (RRN)           -> Lmtrs[21]
 *   [21] (unused)                    -> Lmtrs[22]
 *   [22] TransactionIdentifier (UTI) -> Lmtrs[23]
 *   [23] TransactionCertificate (TC) -> Lmtrs[24]
 *   [24] TerminalVerificationResults -> Lmtrs[25]
 *   [25] TransactionStatusIndicator  -> Lmtrs[26]
 *   [26] ApplicationID (AID)         -> Lmtrs[27]
 *   [27] ApplicationLabel            -> Lmtrs[28]
 *   [28] SignatureFlag               -> Lmtrs[29]
 */
function buildPOSabilityResponse(transCode, responseCode, amount, salesRef) {
  const desc = POSABILITY_ERRORS[responseCode] || 'UNKNOWN';
  const txNum = posabilityState.transactionCounter++;
  const batch = 'B' + String(txNum).padStart(6, '0');
  const authCode = 'A' + String(Math.floor(Math.random() * 100000)).padStart(5, '0');
  const rrn = String(txNum).padStart(12, '0');
  const uti = 'UTI' + Date.now();
  const tc = 'TC' + Math.floor(Math.random() * 1e10);
  const tvr = '0000000000';
  const tsi = 'E800';
  const aid = 'A0000000041010';
  const appLabel = 'VISA CREDIT';

  const fields = [
    'Resp',                           // [0]  -> Lmtrs[1]
    transCode,                        // [1]  -> Lmtrs[2]  TransactionCode
    responseCode,                     // [2]  -> Lmtrs[3]  ResponseCode ('00' = success)
    desc,                             // [3]  -> Lmtrs[4]  Description
    'TERM' + emulatorState.tillNumber,// [4]  -> Lmtrs[5]  TerminalID
    'DEV001',                         // [5]  -> Lmtrs[6]  DeviceID
    amount,                           // [6]  -> Lmtrs[7]  Amount (refund)
    '0',                              // [7]  -> Lmtrs[8]  Amount2
    amount,                           // [8]  -> Lmtrs[9]  Amount (purchase)
    salesRef,                         // [9]  -> Lmtrs[10] SalesReference
    '',                               // [10] -> Lmtrs[11]
    '',                               // [11] -> Lmtrs[12]
    'MERCH001',                       // [12] -> Lmtrs[13] MerchantID
    'EMULATOR MERCHANT',              // [13] -> Lmtrs[14] MerchantName
    '123 TEST STREET',                // [14] -> Lmtrs[15] MerchantAddress
    '************1234',               // [15] -> Lmtrs[16] CardNumber
    '12/28',                          // [16] -> Lmtrs[17] CardExpiry
    '',                               // [17] -> Lmtrs[18]
    batch,                            // [18] -> Lmtrs[19] Batch
    authCode,                         // [19] -> Lmtrs[20] ApprovalCode
    rrn,                              // [20] -> Lmtrs[21] RetailerRef (RRN)
    '',                               // [21] -> Lmtrs[22]
    uti,                              // [22] -> Lmtrs[23] UTI
    tc,                               // [23] -> Lmtrs[24] TC
    tvr,                              // [24] -> Lmtrs[25] TVR
    tsi,                              // [25] -> Lmtrs[26] TSI
    aid,                              // [26] -> Lmtrs[27] AID
    appLabel,                         // [27] -> Lmtrs[28] AppLabel
    '',                               // [28] -> Lmtrs[29] Signature
  ];

  return fields.join('|') + '|';
}

// ─── TCP Server (handles both legacy agproxy and POSability protocols) ───────

const tcpServer = net.createServer((socket) => {
  console.log(`[TCP] Connection from ${socket.remoteAddress}:${socket.remotePort}`);

  socket.on('data', (data) => {
    const raw = data.toString('utf8');
    console.log(`[TCP] Received ${data.length} bytes: ${raw.substring(0, 200)}`);

    // Detect POSability protocol: pipe-delimited starting with "Req|"
    if (raw.startsWith('Req|')) {
      const parts = raw.split('|');
      const transCode = parts[1] || '0000';
      const amount = parts[2] || '0.00';
      const salesRef = parts[6] || 'EMU-REF';

      // Determine response code
      let responseCode = '00'; // SUCCESS
      if (posabilityState.failWithCode !== 'none') {
        responseCode = posabilityState.failWithCode;
      }

      const response = buildPOSabilityResponse(transCode, responseCode, amount, salesRef);
      console.log(`[TCP/POSability] ${transCode} -> ResponseCode=${responseCode} (${POSABILITY_ERRORS[responseCode] || 'UNKNOWN'})`);
      logTransaction('posability_' + transCode, 0, responseCode === '00' ? 0 : parseInt(responseCode));

      socket.write(response, 'utf8');
    } else {
      // Legacy agproxy.dll binary protocol - return FT_OK (4 bytes LE 0)
      console.log(`[TCP/Legacy] Binary request - returning FT_OK`);
      const response = Buffer.alloc(4, 0);
      socket.write(response);
    }
  });

  socket.on('error', (err) => {
    console.log(`[TCP] Socket error: ${err.message}`);
  });

  socket.on('close', () => {
    console.log(`[TCP] Connection closed`);
  });
});

tcpServer.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.log(`[TCP] Port ${NOMAD_TCP_PORT} already in use (real Nomad server running?) - TCP emulator skipped.`);
  } else {
    console.log(`[TCP] Server error: ${err.message}`);
  }
});

tcpServer.listen(NOMAD_TCP_PORT, () => {
  console.log(`TCP Server: port ${NOMAD_TCP_PORT} (legacy agproxy.dll / POSability)`);
});

// Also listen on a dedicated POSability port so SocketServiceSetup can point here
const posabilityServer = net.createServer((socket) => {
  console.log(`[POSability] Connection from ${socket.remoteAddress}:${socket.remotePort}`);

  socket.on('data', (data) => {
    const raw = data.toString('utf8');
    console.log(`[POSability] Received: ${raw.substring(0, 200)}`);

    if (raw.startsWith('Req|')) {
      const parts = raw.split('|');
      const transCode = parts[1] || '0000';
      const amount = parts[2] || '0.00';
      const salesRef = parts[6] || 'EMU-REF';

      let responseCode = '00';
      if (posabilityState.failWithCode !== 'none') {
        responseCode = posabilityState.failWithCode;
      }

      const response = buildPOSabilityResponse(transCode, responseCode, amount, salesRef);
      console.log(`[POSability] ${transCode} -> ${responseCode} (${POSABILITY_ERRORS[responseCode] || 'UNKNOWN'})`);
      logTransaction('posability_' + transCode, 0, responseCode === '00' ? 0 : parseInt(responseCode));

      socket.write(response, 'utf8');
    } else {
      console.log(`[POSability] Unexpected non-Req data, echoing empty success`);
      socket.write(buildPOSabilityResponse('0000', '00', '0.00', 'UNKNOWN'), 'utf8');
    }
  });

  socket.on('error', (err) => {
    console.log(`[POSability] Socket error: ${err.message}`);
  });

  socket.on('close', () => {
    console.log(`[POSability] Connection closed`);
  });
});

posabilityServer.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.log(`[POSability] Port ${POSABILITY_TCP_PORT} already in use - skipped.`);
  } else {
    console.log(`[POSability] Server error: ${err.message}`);
  }
});

posabilityServer.listen(POSABILITY_TCP_PORT, () => {
  console.log(`POSability: port ${POSABILITY_TCP_PORT} (set SocketServiceSetup Host=127.0.0.1 Port=${POSABILITY_TCP_PORT})`);
});


// ─── Dashboard HTML ──────────────────────────────────────────────────────────

function getDashboardHTML() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Nomad EFT Emulator - K8T-17056</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #1a1a2e; color: #eee; }
    .header { background: #16213e; padding: 16px 24px; border-bottom: 3px solid #e94560; display: flex; align-items: center; gap: 16px; }
    .header h1 { font-size: 20px; color: #e94560; }
    .header .badge { background: #e94560; color: white; padding: 2px 10px; border-radius: 12px; font-size: 12px; font-weight: bold; }
    .container { max-width: 1200px; margin: 0 auto; padding: 24px; display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }
    .card { background: #16213e; border-radius: 8px; padding: 20px; border: 1px solid #0f3460; }
    .card h2 { color: #e94560; font-size: 16px; margin-bottom: 16px; border-bottom: 1px solid #0f3460; padding-bottom: 8px; }
    .card.full-width { grid-column: 1 / -1; }
    label { display: block; font-size: 13px; color: #aaa; margin-bottom: 4px; margin-top: 12px; }
    label:first-child { margin-top: 0; }
    select, input { width: 100%; padding: 8px 12px; background: #0f3460; border: 1px solid #1a1a5e; border-radius: 4px; color: #eee; font-size: 14px; }
    select:focus, input:focus { outline: none; border-color: #e94560; }
    button { padding: 10px 20px; border: none; border-radius: 4px; cursor: pointer; font-size: 14px; font-weight: 600; margin-top: 16px; }
    .btn-primary { background: #e94560; color: white; }
    .btn-primary:hover { background: #d63851; }
    .btn-success { background: #28a745; color: white; }
    .btn-success:hover { background: #218838; }
    .btn-warning { background: #ffc107; color: #333; }
    .btn-warning:hover { background: #e0a800; }
    .btn-danger { background: #dc3545; color: white; }
    .btn-danger:hover { background: #c82333; }
    .btn-sm { padding: 6px 12px; font-size: 12px; margin-top: 0; }

    /* Fatal error preview - matches IQPOSWarning form layout */
    .fatal-preview { background: #e0e0e0; border: 3px solid #4a7dbd; border-radius: 6px; padding: 0; margin-top: 16px; color: #333; overflow: hidden; }
    .fatal-preview .preview-titlebar { background: #4a7dbd; color: white; padding: 6px 12px; font-size: 13px; display: flex; justify-content: space-between; }
    .fatal-preview .preview-top { display: flex; padding: 12px; border-bottom: 1px solid #ccc; min-height: 80px; }
    .fatal-preview .preview-logo { width: 80px; height: 80px; background: #fff; border: 1px solid #ccc; display: flex; align-items: center; justify-content: center; font-size: 11px; color: #666; margin-right: 12px; flex-shrink: 0; }
    .fatal-preview .preview-body { padding: 20px; text-align: center; }
    .fatal-preview .preview-main-msg { color: #dc0000; font-size: 16px; font-weight: bold; font-family: Tahoma, sans-serif; line-height: 1.4; }
    .fatal-preview .preview-details { margin-top: 16px; color: #333; font-size: 13px; font-family: Tahoma, sans-serif; line-height: 1.8; }
    .fatal-preview .preview-details .error-code-line { font-weight: bold; font-size: 14px; }
    .fatal-preview .preview-details .timestamp-line { margin-top: 8px; color: #555; }
    .fatal-preview .preview-footer { text-align: center; padding: 12px; border-top: 1px solid #ccc; }
    .fatal-preview .preview-footer button { background: #e0e0e0; border: 1px solid #999; padding: 6px 20px; border-radius: 4px; cursor: default; font-size: 12px; }

    /* Transaction log */
    .log-table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
    .log-table th { text-align: left; padding: 6px 8px; background: #0f3460; color: #aaa; font-weight: normal; }
    .log-table td { padding: 5px 8px; border-bottom: 1px solid #1a1a5e; }
    .log-table .rc-ok { color: #28a745; }
    .log-table .rc-err { color: #e94560; font-weight: bold; }
    .log-table .fn { color: #4ecdc4; }

    /* Quick error buttons */
    .quick-errors { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
    .quick-errors button { padding: 4px 8px; font-size: 11px; margin-top: 0; }

    /* Status indicator */
    .status { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; margin-top: 8px; }
    .status .dot { width: 10px; height: 10px; border-radius: 50%; }
    .status .dot.green { background: #28a745; }
    .status .dot.red { background: #e94560; }

    /* Error reference table */
    .error-ref { max-height: 400px; overflow-y: auto; }
    .error-ref table { width: 100%; border-collapse: collapse; font-size: 12px; }
    .error-ref th { position: sticky; top: 0; background: #0f3460; padding: 6px 8px; text-align: left; color: #aaa; }
    .error-ref td { padding: 4px 8px; border-bottom: 1px solid #1a1a5e; }
    .error-ref td:first-child { font-weight: bold; color: #e94560; white-space: nowrap; }
    .error-ref td:nth-child(2) { color: #4ecdc4; font-family: monospace; white-space: nowrap; }
    .error-ref tr:hover { background: #0f3460; }
    .error-ref tr.highlighted { background: #2a1a3e; }
  </style>
</head>
<body>

<div class="header">
  <h1>Nomad EFT Emulator</h1>
  <span class="badge">K8T-17056</span>
  <span style="color: #aaa; font-size: 13px;">Fatal Error Display Testing Tool</span>
</div>

<div class="container">

  <!-- Configuration Panel -->
  <div class="card">
    <h2>Error Injection Configuration</h2>

    <label>Fail At Step</label>
    <select id="failAtStep">
      <option value="none">None (Happy Path)</option>
      <option value="in_add_invoice">in_add_invoice (Invoice Creation)</option>
      <option value="gf_set_till">gf_set_till (Set Till)</option>
      <option value="ft_set_purchase_amount">ft_set_purchase_amount (Set Amount)</option>
      <option value="gf_get_token_details">gf_get_token_details (Card Read)</option>
      <option value="ft4_commit_transaction">ft4_commit_transaction (Commit)</option>
      <option value="gf_confirm" selected>gf_confirm (Confirm - most common fatal)</option>
    </select>

    <label>Error Code</label>
    <select id="errorCode"></select>

    <div class="quick-errors">
      <strong style="font-size: 11px; color: #aaa; width: 100%;">Quick Select (from Jira K8T-17056):</strong>
      <button class="btn-danger btn-sm" onclick="quickError(32051)">32051 SUBSYSTEM_FAILURE</button>
      <button class="btn-warning btn-sm" onclick="quickError(32036)">32036 LIMIT_EXCEEDED</button>
      <button class="btn-warning btn-sm" onclick="quickError(32010)">32010 EXTERNAL_BREAK</button>
      <button class="btn-warning btn-sm" onclick="quickError(32028)">32028 INVALID_HANDLE</button>
      <button class="btn-warning btn-sm" onclick="quickError(32072)">32072 SERVER_UNAVAILABLE</button>
      <button class="btn-warning btn-sm" onclick="quickError(32015)">32015 INSUFFICIENT_FUNDS</button>
    </div>

    <label>Till Number</label>
    <input type="number" id="tillNumber" value="16" min="1" max="999">

    <div style="display: flex; gap: 8px;">
      <button class="btn-primary" onclick="applyConfig()">Apply Configuration</button>
      <button class="btn-warning" onclick="resetConfig()">Reset to Defaults</button>
    </div>

    <div class="status" id="configStatus">
      <span class="dot green"></span>
      <span>Ready - Happy Path</span>
    </div>
  </div>

  <!-- POSability Configuration -->
  <div class="card">
    <h2>POSability Configuration (TCP Port ${POSABILITY_TCP_PORT})</h2>
    <p style="font-size: 12px; color: #888; margin-bottom: 8px;">Controls the Nomad POSability socket service response. This is what IQNomadPOSability.pas talks to.</p>

    <label>Response Code</label>
    <select id="posFailCode">
      <option value="none">00 - SUCCESS (Happy Path)</option>
    </select>

    <div class="quick-errors">
      <strong style="font-size: 11px; color: #aaa; width: 100%;">Quick Select:</strong>
      <button class="btn-danger btn-sm" onclick="quickPosError('140')">140 HOST DOWN</button>
      <button class="btn-warning btn-sm" onclick="quickPosError('101')">101 INVALID REQUEST</button>
      <button class="btn-warning btn-sm" onclick="quickPosError('118')">118 CARD NOT SUPPORTED</button>
      <button class="btn-warning btn-sm" onclick="quickPosError('131')">131 PED NOT CONNECTED</button>
      <button class="btn-warning btn-sm" onclick="quickPosError('117')">117 LIMIT EXCEEDED</button>
      <button class="btn-warning btn-sm" onclick="quickPosError('104')">104 TXN IN PROGRESS</button>
    </div>

    <div style="display: flex; gap: 8px;">
      <button class="btn-primary" onclick="applyPosConfig()">Apply POSability Config</button>
      <button class="btn-warning" onclick="resetPosConfig()">Reset to Success</button>
    </div>

    <div class="status" id="posConfigStatus">
      <span class="dot green"></span>
      <span>Ready - Happy Path (00 SUCCESS)</span>
    </div>
  </div>

  <!-- Fatal Error Preview -->
  <div class="card">
    <h2>Fatal Error Screen Preview (K8T-17056)</h2>
    <p style="font-size: 12px; color: #888; margin-bottom: 8px;">This previews exactly what the cashier sees on the IQPOSWarning form.</p>

    <div class="fatal-preview" id="fatalPreview">
      <div class="preview-titlebar">
        <span>Nomad Fatal Exception</span>
        <span style="font-size: 11px;">Version 2025.11.0.4</span>
      </div>
      <div class="preview-top">
        <div class="preview-logo">ERP Go<br><small>Enterprise</small></div>
        <div></div>
      </div>
      <div class="preview-body">
        <div class="preview-main-msg" id="previewMainMsg">
          A Fatal EFT / Service Item Error has occurred and the current Sale will now be Cancelled. Please discard any EFT Vouchers printed for this sale
        </div>
        <div class="preview-details" id="previewDetails">
          <div class="error-code-line">Error Code: 32051 - FT_SUBSYSTEM_FAILURE</div>
          <div style="margin-top: 4px;">An internal Nomad error has occurred. This could indicate an invalid configuration, missing or damaged system files, network blackouts, or insufficient disk space. Please call the system administrator.</div>
          <div class="timestamp-line" id="previewTimestamp">21/04/2026 14:30 - Till: 16</div>
        </div>
      </div>
      <div class="preview-footer">
        <button>&#x2714; F10 Accept</button>
      </div>
    </div>
  </div>

  <!-- Run Scenario -->
  <div class="card">
    <h2>Run Test Scenario</h2>
    <p style="font-size: 12px; color: #888;">Simulates a full Nomad EFT transaction lifecycle through all API steps.</p>

    <label>Sale Amount (cents)</label>
    <input type="number" id="saleAmount" value="10000" min="1">

    <label>Cashier Name</label>
    <input type="text" id="cashierName" value="CASHIER1">

    <button class="btn-success" onclick="runScenario()">&#x25B6; Run Full Transaction</button>

    <div id="scenarioResult" style="margin-top: 16px; font-size: 12px;"></div>
  </div>

  <!-- Transaction Log -->
  <div class="card">
    <h2>Transaction Log</h2>
    <div style="display: flex; justify-content: space-between; align-items: center;">
      <span style="font-size: 12px; color: #888;" id="logCount">0 entries</span>
      <button class="btn-sm btn-warning" onclick="clearLog()">Clear</button>
    </div>
    <div style="max-height: 350px; overflow-y: auto;">
      <table class="log-table" id="logTable">
        <thead><tr><th>Time</th><th>Function</th><th>Handle</th><th>RC</th></tr></thead>
        <tbody id="logBody"></tbody>
      </table>
    </div>
  </div>

  <!-- Error Code Reference -->
  <div class="card full-width">
    <h2>Nomad Error Code Reference (NomadErrorInfo.pas)</h2>
    <p style="font-size: 12px; color: #888; margin-bottom: 8px;">
      All error codes from NOMADAPI.pas with descriptions from NomadErrorInfo.pas.
      Click a row to select that error code.
    </p>
    <div class="error-ref" id="errorRef"></div>
  </div>

</div>

<script>
const FT_BASE_RC = 32000;
let allErrors = [];

// Load error codes into the dropdown and reference table
async function loadErrors() {
  const resp = await fetch('/api/errors');
  allErrors = await resp.json();

  const sel = document.getElementById('errorCode');
  sel.innerHTML = '';
  allErrors.forEach(e => {
    const opt = document.createElement('option');
    opt.value = e.code;
    opt.textContent = e.code + ' - ' + e.mnemonic;
    if (e.code === 32051) opt.selected = true;
    sel.appendChild(opt);
  });

  // Build reference table
  const ref = document.getElementById('errorRef');
  let html = '<table><thead><tr><th>Code</th><th>Mnemonic</th><th>Description</th></tr></thead><tbody>';
  allErrors.forEach(e => {
    html += '<tr onclick="quickError(' + e.code + ')" style="cursor:pointer"><td>' + e.code + '</td><td>' + e.mnemonic + '</td><td>' + e.description + '</td></tr>';
  });
  html += '</tbody></table>';
  ref.innerHTML = html;
}

function quickError(code) {
  document.getElementById('errorCode').value = code;
  updatePreview();
}

function updatePreview() {
  const code = parseInt(document.getElementById('errorCode').value);
  const till = document.getElementById('tillNumber').value;
  const err = allErrors.find(e => e.code === code) || { code, mnemonic: 'UNKNOWN', description: 'Unknown error code ' + code };
  const now = new Date();
  const ts = now.getDate().toString().padStart(2,'0') + '/' +
             (now.getMonth()+1).toString().padStart(2,'0') + '/' +
             now.getFullYear() + ' ' +
             now.getHours().toString().padStart(2,'0') + ':' +
             now.getMinutes().toString().padStart(2,'0');

  document.getElementById('previewDetails').innerHTML =
    '<div class="error-code-line">Error Code: ' + err.code + ' - ' + err.mnemonic + '</div>' +
    '<div style="margin-top:4px;">' + err.description + '</div>' +
    '<div class="timestamp-line">' + ts + ' - Till: ' + till + '</div>';

  // Highlight in reference table
  const rows = document.querySelectorAll('.error-ref tr');
  rows.forEach(r => r.classList.remove('highlighted'));
  rows.forEach(r => {
    if (r.querySelector('td') && r.querySelector('td').textContent == code.toString()) {
      r.classList.add('highlighted');
    }
  });
}

async function applyConfig() {
  const failAtStep = document.getElementById('failAtStep').value;
  const errorCode = parseInt(document.getElementById('errorCode').value);
  const tillNumber = parseInt(document.getElementById('tillNumber').value);

  const resp = await fetch('/api/configure', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ failAtStep, errorCode, tillNumber })
  });
  const data = await resp.json();

  const statusEl = document.getElementById('configStatus');
  if (failAtStep === 'none') {
    statusEl.innerHTML = '<span class="dot green"></span><span>Ready - Happy Path (all calls succeed)</span>';
  } else {
    statusEl.innerHTML = '<span class="dot red"></span><span>Injecting ' + data.errorInfo.mnemonic + ' (' + errorCode + ') at ' + failAtStep + '</span>';
  }

  updatePreview();
}

async function resetConfig() {
  await fetch('/api/reset', { method: 'POST' });
  document.getElementById('failAtStep').value = 'none';
  document.getElementById('errorCode').value = '32051';
  document.getElementById('tillNumber').value = '16';
  document.getElementById('configStatus').innerHTML = '<span class="dot green"></span><span>Ready - Happy Path</span>';
  updatePreview();
}

async function runScenario() {
  const amount = parseInt(document.getElementById('saleAmount').value);
  const cashier = document.getElementById('cashierName').value;
  const till = parseInt(document.getElementById('tillNumber').value);

  const resp = await fetch('/api/run-scenario', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ amount, cashier, till })
  });
  const data = await resp.json();

  const resultEl = document.getElementById('scenarioResult');
  if (data.success) {
    resultEl.innerHTML = '<div style="color:#28a745;font-weight:bold;">&#x2714; Transaction completed successfully</div>' +
      '<div style="margin-top:4px;">Handle: ' + data.handle + ' | Steps: ' + data.steps.length + '</div>';
  } else {
    resultEl.innerHTML =
      '<div style="color:#e94560;font-weight:bold;">&#x2718; FATAL ERROR at ' + data.error.step + '</div>' +
      '<div style="margin-top:4px;padding:8px;background:#2a1a1a;border-radius:4px;border:1px solid #e94560;">' +
      '<div>Error Code: <strong>' + data.error.code + '</strong> - <strong>' + data.error.mnemonic + '</strong></div>' +
      '<div style="margin-top:4px;color:#ccc;">' + data.error.description + '</div>' +
      '<div style="margin-top:4px;color:#888;">' + data.error.fatalDisplay.timestamp + ' - Till: ' + data.error.fatalDisplay.tillNumber + '</div>' +
      '</div>';
  }

  refreshLog();
}

async function refreshLog() {
  const resp = await fetch('/api/transactions?limit=50');
  const txns = await resp.json();

  const tbody = document.getElementById('logBody');
  tbody.innerHTML = '';
  txns.forEach(t => {
    const ts = new Date(t.timestamp);
    const timeStr = ts.getHours().toString().padStart(2,'0') + ':' +
                    ts.getMinutes().toString().padStart(2,'0') + ':' +
                    ts.getSeconds().toString().padStart(2,'0');
    const rcClass = t.rc === 0 ? 'rc-ok' : 'rc-err';
    tbody.innerHTML += '<tr><td>' + timeStr + '</td><td class="fn">' + t.function + '</td><td>' + t.handle + '</td><td class="' + rcClass + '">' + t.rc + (t.rc !== 0 ? ' ' + t.rcMnemonic : '') + '</td></tr>';
  });

  document.getElementById('logCount').textContent = txns.length + ' entries';
}

async function clearLog() {
  await fetch('/api/reset', { method: 'POST' });
  refreshLog();
}

// Event listeners
document.getElementById('errorCode').addEventListener('change', updatePreview);
document.getElementById('tillNumber').addEventListener('input', updatePreview);
document.getElementById('failAtStep').addEventListener('change', updatePreview);

// Initial load
loadErrors().then(() => {
  updatePreview();
  refreshLog();
});
loadPosErrors();
setInterval(refreshLog, 5000);

async function loadPosErrors() {
  const resp = await fetch('/api/posability/errors');
  const errors = await resp.json();
  const sel = document.getElementById('posFailCode');
  sel.innerHTML = '<option value="none">00 - SUCCESS (Happy Path)</option>';
  errors.forEach(e => {
    if (e.code === '00') return;
    const opt = document.createElement('option');
    opt.value = e.code;
    opt.textContent = e.code + ' - ' + e.description;
    sel.appendChild(opt);
  });
  // Load current state
  const stateResp = await fetch('/api/posability/state');
  const state = await stateResp.json();
  sel.value = state.failWithCode;
  updatePosStatus(state.failWithCode, state.description);
}

function quickPosError(code) {
  document.getElementById('posFailCode').value = code;
  applyPosConfig();
}

async function applyPosConfig() {
  const failWithCode = document.getElementById('posFailCode').value;
  const resp = await fetch('/api/posability/configure', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ failWithCode })
  });
  const data = await resp.json();
  updatePosStatus(data.failWithCode, data.description);
}

async function resetPosConfig() {
  document.getElementById('posFailCode').value = 'none';
  const resp = await fetch('/api/posability/configure', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ failWithCode: 'none' })
  });
  const data = await resp.json();
  updatePosStatus(data.failWithCode, data.description);
}

function updatePosStatus(code, desc) {
  const el = document.getElementById('posConfigStatus');
  if (code === 'none') {
    el.innerHTML = '<span class="dot green"></span><span>Ready - Happy Path (00 SUCCESS)</span>';
  } else {
    el.innerHTML = '<span class="dot red"></span><span>Injecting error: ' + code + ' - ' + desc + '</span>';
  }
}
</script>

</body>
</html>`;
}
