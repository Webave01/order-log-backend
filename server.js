require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';
if (!process.env.JWT_SECRET) console.warn('WARNING: JWT_SECRET not set. Using default - set this in Render Environment so sessions survive restarts.');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});
// Set timezone to Eastern for all connections
pool.on('connect', async (client) => {
  try {
    const tz = await client.query("SELECT value FROM settings WHERE key = 'timezone'");
    const timezone = tz.rows.length > 0 ? tz.rows[0].value : 'America/New_York';
    await client.query("SET timezone = '" + timezone.replace(/'/g, '') + "'");
  } catch(e) { await client.query("SET timezone = 'America/New_York'"); }
});


// ============================================================
// Cloudflare R2 object storage (S3-compatible, signed manually
// with Node crypto so no extra npm dependency is required)
// ============================================================
const crypto = require('crypto');
const R2 = {
  accountId: process.env.R2_ACCOUNT_ID || '',
  accessKey: process.env.R2_ACCESS_KEY_ID || '',
  secretKey: process.env.R2_SECRET_ACCESS_KEY || '',
  bucket: process.env.R2_BUCKET || '',
  publicUrl: (process.env.R2_PUBLIC_URL || '').replace(/\/+$/, ''),
  get enabled() { return !!(this.accountId && this.accessKey && this.secretKey && this.bucket && this.publicUrl); },
  get host() { return this.accountId + '.r2.cloudflarestorage.com'; }
};
if (!R2.enabled) console.warn('R2 not configured - photos will continue to be stored in the database.');


// Track R2 health so failures are visible instead of silent
const R2Health = { lastError: null, lastErrorAt: null, failCount: 0, successCount: 0 };
function r2Fail(e) { R2Health.lastError = e.message; R2Health.lastErrorAt = new Date().toISOString(); R2Health.failCount++; console.error('R2 FAILURE:', e.message); }
function r2Ok() { R2Health.successCount++; if (R2Health.failCount > 0 && R2Health.successCount > 3) { R2Health.lastError = null; R2Health.failCount = 0; } }

function hmac(key, str) { return crypto.createHmac('sha256', key).update(str, 'utf8').digest(); }
function sha256hex(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

// Minimal AWS Signature V4 for a single PUT/DELETE against R2
async function r2Request(method, key, body, contentType) {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256hex(body || Buffer.alloc(0));
  const canonicalUri = '/' + R2.bucket + '/' + key.split('/').map(encodeURIComponent).join('/');

  const headers = {
    'host': R2.host,
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate
  };
  if (contentType) headers['content-type'] = contentType;

  const signedHeaders = Object.keys(headers).sort().join(';');
  const canonicalHeaders = Object.keys(headers).sort().map(h => h + ':' + headers[h] + '\n').join('');
  const canonicalRequest = [method, canonicalUri, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
  const scope = dateStamp + '/auto/s3/aws4_request';
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256hex(Buffer.from(canonicalRequest, 'utf8'))].join('\n');

  let signingKey = hmac('AWS4' + R2.secretKey, dateStamp);
  signingKey = hmac(signingKey, 'auto');
  signingKey = hmac(signingKey, 's3');
  signingKey = hmac(signingKey, 'aws4_request');
  const signature = crypto.createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex');

  headers['Authorization'] = 'AWS4-HMAC-SHA256 Credential=' + R2.accessKey + '/' + scope +
    ', SignedHeaders=' + signedHeaders + ', Signature=' + signature;

  const resp = await fetch('https://' + R2.host + canonicalUri, { method, headers, body: body || undefined });
  if (!resp.ok) {
    const text = await resp.text().catch(() => '');
    throw new Error('R2 ' + method + ' failed (' + resp.status + '): ' + text.slice(0, 300));
  }
  return true;
}

// Upload a data URL to R2, return its public https URL
async function r2Upload(dataUrl, prefix) {
  const m = /^data:(image\/[\w+.-]+);base64,(.+)$/i.exec(dataUrl || '');
  if (!m) throw new Error('Not a base64 image');
  const contentType = m[1];
  const buf = Buffer.from(m[2], 'base64');
  const ext = contentType.split('/')[1].replace('jpeg', 'jpg').replace(/[^a-z0-9]/gi, '') || 'jpg';
  const key = (prefix || 'misc') + '/' + Date.now() + '-' + crypto.randomBytes(6).toString('hex') + '.' + ext;
  await r2Request('PUT', key, buf, contentType);
  r2Ok();
  return R2.publicUrl + '/' + key;
}

// Delete by public URL (best effort - never blocks the caller)
async function r2Delete(url) {
  try {
    if (!R2.enabled || !url || url.indexOf(R2.publicUrl) !== 0) return;
    const key = url.slice(R2.publicUrl.length + 1);
    await r2Request('DELETE', key, null, null);
  } catch (e) { console.error('R2 delete failed:', e.message); }
}

app.use(cors());
// 3mb was too tight: a scan payload is a base64 image (~33% larger than the file)
// plus the request JSON, and a high-resolution phone photo clears it. Oversize is
// now also reported properly by the global error handler at the bottom of this file.
app.use(express.json({ limit: '12mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// === Schedule Routes (Driver Scheduling & Pay) ===
const scheduleRoutes = require('./schedule-routes');
// Node 18+ has native fetch; guard for older runtimes
if (typeof fetch === 'undefined') { try { global.fetch = require('node-fetch'); } catch (e) { console.warn('fetch unavailable - ticket scanning requires Node 18+'); } }

const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token provided' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (err) {
    if (err && err.name === 'TokenExpiredError') return res.status(401).json({ error: 'Session expired. Please sign in again.', code: 'TOKEN_EXPIRED' });
    res.status(401).json({ error: 'Session invalid. Please sign in again.', code: 'TOKEN_INVALID' });
  }
};

const adminOnly = (req, res, next) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
};

// Permission-based access: admin always allowed, others checked against permissions array
const requirePerm = (perm) => async (req, res, next) => {
  if (req.user.role === 'admin') return next();
  try {
    const result = await pool.query('SELECT permissions FROM users WHERE id = $1', [req.user.id]);
    const perms = result.rows[0]?.permissions || [];
    if (perms.includes(perm)) return next();
    return res.status(403).json({ error: 'Access denied - missing permission: ' + perm });
  } catch(e) {
    return res.status(403).json({ error: 'Access denied' });
  }
};

async function initDB() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username VARCHAR(50) UNIQUE NOT NULL,
        password VARCHAR(255) NOT NULL,
        role VARCHAR(20) NOT NULL DEFAULT 'attendant',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
      CREATE TABLE IF NOT EXISTS cleaners (
        id SERIAL PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        address VARCHAR(255),
        rate DECIMAL(10,2) NOT NULL,
        route VARCHAR(20) NOT NULL DEFAULT 'east',
        min_weight DECIMAL(10,2) DEFAULT 10,
        congestion_zone BOOLEAN DEFAULT false,
        congestion_rate DECIMAL(10,2) DEFAULT 5.00,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
      CREATE TABLE IF NOT EXISTS extras (
        id SERIAL PRIMARY KEY,
        name VARCHAR(100) NOT NULL,
        price DECIMAL(10,2) NOT NULL,
        category VARCHAR(50) DEFAULT 'Other',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
      CREATE TABLE IF NOT EXISTS cleaner_extras (
        id SERIAL PRIMARY KEY,
        cleaner_id INTEGER REFERENCES cleaners(id) ON DELETE CASCADE,
        extra_id INTEGER REFERENCES extras(id) ON DELETE CASCADE,
        custom_price DECIMAL(10,2) NOT NULL,
        UNIQUE(cleaner_id, extra_id)
      );
      CREATE TABLE IF NOT EXISTS staff_names (
        id SERIAL PRIMARY KEY,
        name VARCHAR(100) NOT NULL UNIQUE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
      CREATE TABLE IF NOT EXISTS orders (
        id SERIAL PRIMARY KEY,
        order_num VARCHAR(50) NOT NULL,
        cleaner_id INTEGER REFERENCES cleaners(id),
        weight DECIMAL(10,2) NOT NULL,
        service_type VARCHAR(20) NOT NULL DEFAULT '24-hour',
        pickup_date DATE NOT NULL,
        bag_color VARCHAR(50) DEFAULT 'White',
        extras INTEGER[] DEFAULT '{}',
        notes TEXT,
        staff_name VARCHAR(50),
        price_adjustment DECIMAL(10,2) DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
      CREATE TABLE IF NOT EXISTS settings (
        id SERIAL PRIMARY KEY,
        key VARCHAR(50) UNIQUE NOT NULL,
        value VARCHAR(255) NOT NULL
      );
    `);
    // Expand settings value to TEXT (separate query to ensure it runs)
    await client.query(`ALTER TABLE settings ALTER COLUMN value TYPE TEXT`);
    await client.query(`ALTER TABLE settings ALTER COLUMN value DROP NOT NULL`);
    await client.query(`
      CREATE TABLE IF NOT EXISTS invoice_tracking (
        id SERIAL PRIMARY KEY,
        cleaner_id INTEGER REFERENCES cleaners(id) ON DELETE CASCADE,
        week_start DATE NOT NULL,
        week_end DATE NOT NULL,
        invoice_amount DECIMAL(10,2) NOT NULL,
        amount_paid DECIMAL(10,2) DEFAULT 0,
        paid_date DATE,
        status VARCHAR(20) DEFAULT 'unpaid',
        notes TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(cleaner_id, week_start)
      );
      ALTER TABLE invoice_tracking ADD COLUMN IF NOT EXISTS billing_cycle VARCHAR(20) DEFAULT 'weekly';
      -- Permanent invoice number, assigned ONCE when the invoice is generated and
      -- never recomputed. The old number was calculated at view time from the current
      -- year and the cleaner's position in the list, so the same invoice showed a
      -- different number in a different year, or after any cleaner was added.
      -- Existing rows stay NULL on purpose: numbering starts from today forward.
      ALTER TABLE invoice_tracking ADD COLUMN IF NOT EXISTS invoice_no INTEGER;
      ALTER TABLE invoice_tracking ADD COLUMN IF NOT EXISTS invoice_no_at TIMESTAMP;
      CREATE UNIQUE INDEX IF NOT EXISTS idx_invoice_no ON invoice_tracking(invoice_no) WHERE invoice_no IS NOT NULL;
    `);
    // Sequence starts above any number the old formula produced, so a new invoice can
    // never be confused with a figure printed under the previous scheme.
    await client.query(`CREATE SEQUENCE IF NOT EXISTS invoice_no_seq START WITH 50001 INCREMENT BY 1`);

    // ---------------------------------------------------------------------
    // invoice_no carries a GLOBAL unique index, so two invoices can never share
    // a number - an attempt is a hard insert failure, not a silent duplicate.
    // Databases created before the 50001 start kept counting from 1 (IF NOT
    // EXISTS leaves an existing sequence alone), which put the house counter in
    // the same low range as the hand-numbered per-customer series. Those two
    // ranges climb towards each other and the meeting point is a failed invoice.
    // Lift the house counter clear of every number a person could type by hand,
    // once. Numbers already issued are untouched; only the next one moves.
    // ---------------------------------------------------------------------
    try {
      const seqNow = await client.query(`SELECT last_value, is_called FROM invoice_no_seq`);
      const cur = parseInt(seqNow.rows[0].last_value, 10);
      if (Number.isFinite(cur) && cur < 50000) {
        // Never step backwards, and never onto a number already on an invoice.
        const used = await client.query(
          `SELECT COALESCE(MAX(invoice_no), 0) AS m FROM invoice_tracking WHERE invoice_no IS NOT NULL`);
        const floor = Math.max(50000, parseInt(used.rows[0].m, 10) || 0);
        await client.query(`SELECT setval('invoice_no_seq', $1, true)`, [floor]);
        console.log('invoice_no_seq lifted from ' + cur + ' to ' + floor +
                    ' - house numbering now starts at ' + (floor + 1) +
                    ', clear of hand-numbered customer series.');
      }
    } catch (e) {
      console.error('Could not lift invoice_no_seq:', e.message);
    }

    // Life Skills is invoiced from the Tremont shop, not Webster Ave - the sample
    // invoice the customer already receives is Kleen Panda letterhead. Fill the DBA
    // fields once, and only while they are still empty, so a later edit stands.
    try {
      const dba = await client.query(
        `UPDATE cleaners
            SET dba_name = 'Kleen Panda Laundromat',
                dba_address = '113 E Tremont Ave, Bronx, NY 10453'
          WHERE name ILIKE 'Life Skills%'
            AND (dba_name IS NULL OR dba_name = '')
          RETURNING name`);
      if (dba.rows.length) console.log('Set Kleen Panda letterhead on: ' + dba.rows.map(r => r.name).join(', '));
    } catch (e) {
      console.error('Could not set Life Skills letterhead:', e.message);
    }

    // Add congestion columns if they don't exist (for existing databases)
    await client.query(`
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS congestion_zone BOOLEAN DEFAULT false;
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS congestion_rate DECIMAL(10,2) DEFAULT 5.00;
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS price_adjustment DECIMAL(10,2) DEFAULT 0;
    `);

    // DBA / address columns
    await client.query(`
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS has_addresses BOOLEAN DEFAULT false;
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS billing_cycle VARCHAR(20) DEFAULT 'weekly';
      -- settles_monthly is SEPARATE from billing_cycle and solves the Golden Star case.
      --   billing_cycle = which record is the billable document of truth:
      --     'weekly'  -> Mon-Sat week rows (the normal case)
      --     'monthly' -> calendar-month rows, 1st to last day (Lincoln Plaza, Harlem)
      --   settles_monthly = the cleaner batches ONE payment per month but the amount is
      --     the sum of the WEEKLY invoices, not a 1st-to-31st figure. Display/collection
      --     convenience only - it never changes which rows are billable.
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS settles_monthly BOOLEAN DEFAULT false;
      -- Billing CYCLE for cleaners who settle in batches (settles_monthly = true).
      --   cycle_weeks  = how many Mon-Sat weeks make one batch. 4 = a rolling
      --                  four-week cycle (13 per year), NOT a calendar month.
      --                  Set 0 to group by calendar month (1st to last day) instead.
      --   cycle_anchor = the MONDAY that cycle #1 starts on. Every later cycle is
      --                  anchor + n*cycle_weeks*7 days. Without it the batches cannot
      --                  line up with what the cleaner actually pays against, so it
      --                  falls back to that cleaner's earliest invoiced Monday.
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS cycle_weeks INTEGER DEFAULT 4;
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS cycle_anchor DATE;
      -- Delivery charge: a flat fee per STOP, counted as distinct pickup days in the
      -- invoice period - the same basis as the congestion surcharge. OFF by default
      -- and switched on per cleaner, so nothing changes for anyone until it is enabled.
      -- A 30 lb pickup costs the same to drive to as a 300 lb one, so this is what
      -- stops small stops being carried by the large ones.
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS delivery_charge BOOLEAN DEFAULT false;
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS delivery_rate DECIMAL(10,2) DEFAULT 0;
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS ticket_format TEXT;
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS dba_name VARCHAR(255);
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS dba_address VARCHAR(255);
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS dba_phone VARCHAR(50);
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS print_invoice BOOLEAN;
      -- Most extras are a flat charge: brought in alone, the order is just that charge.
      -- A few items are handled like ordinary laundry (a small rug), so an order holding
      -- only one of those owes the cleaner's weight minimum instead.
      ALTER TABLE extras ADD COLUMN IF NOT EXISTS counts_as_laundry BOOLEAN DEFAULT false;
      -- Flat-rate customers (a school on a fixed monthly contract) are not billed by
      -- weight at all: one agreed amount a month whatever the pounds, with the scope
      -- of the agreement printed on the invoice, and often their own invoice numbers
      -- carried over from whatever they were billed on before this app.
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS flat_monthly_rate DECIMAL(10,2);
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS flat_rate_services TEXT;
      ALTER TABLE cleaners ADD COLUMN IF NOT EXISTS invoice_series_next INTEGER;
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS customer_address VARCHAR(255);
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS customer_apt VARCHAR(50);
    `);

    // Who lands in the weekly "All PDF" batch. This used to be a hardcoded list of
    // names in the frontend, which meant changing it took a code deploy and a
    // renamed cleaner silently started printing again.
    // The column is deliberately NULLable: a NULL marks a row this backfill has not
    // seen yet, so the two statements below run exactly once and never undo a
    // checkbox the admin has since changed.
    await pool.query(`
      UPDATE cleaners SET print_invoice = false
      WHERE print_invoice IS NULL AND (
        name ILIKE '%lincoln plaza%' OR name ILIKE '%harlem%' OR
        name ILIKE '%laundry day%'  OR name ILIKE '%morris%'  OR
        name ILIKE '%omni%');
    `);
    await pool.query(`UPDATE cleaners SET print_invoice = true WHERE print_invoice IS NULL;`);
    await pool.query(`ALTER TABLE cleaners ALTER COLUMN print_invoice SET DEFAULT true;`);

    // Cleaner addresses table
    await client.query(`
      CREATE TABLE IF NOT EXISTS cleaner_addresses (
        id SERIAL PRIMARY KEY,
        cleaner_id INTEGER NOT NULL REFERENCES cleaners(id) ON DELETE CASCADE,
        address TEXT NOT NULL,
        apt VARCHAR(100),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    // Order photos
    await client.query(`
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS photos JSONB DEFAULT '[]'::jsonb;
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMP;
      CREATE INDEX IF NOT EXISTS idx_orders_cleaner_created ON orders(cleaner_id, created_at DESC);
    `);

    // Order edit history
    await client.query(`
      CREATE TABLE IF NOT EXISTS order_history (
        id SERIAL PRIMARY KEY,
        order_id INTEGER,
        action VARCHAR(20),
        previous_data JSONB,
        changed_by VARCHAR(50),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    // Vehicle logs (mileage, damage inspections)
    await client.query(`
      CREATE TABLE IF NOT EXISTS vehicle_logs (
        id SERIAL PRIMARY KEY,
        driver_name VARCHAR(100) NOT NULL,
        log_type VARCHAR(20) NOT NULL,
        mileage INTEGER,
        gallons DECIMAL(6,2),
        cost DECIMAL(8,2),
        notes TEXT,
        photos JSONB DEFAULT '[]'::jsonb,
        vehicle VARCHAR(100),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
      ALTER TABLE vehicle_logs ADD COLUMN IF NOT EXISTS checklist JSONB;
      ALTER TABLE vehicle_logs ADD COLUMN IF NOT EXISTS has_issues BOOLEAN DEFAULT false;
      ALTER TABLE vehicle_logs ADD COLUMN IF NOT EXISTS issues TEXT;
      ALTER TABLE vehicle_logs ADD COLUMN IF NOT EXISTS resolved BOOLEAN DEFAULT false;
      ALTER TABLE vehicle_logs ADD COLUMN IF NOT EXISTS resolved_by VARCHAR(100);
      ALTER TABLE vehicle_logs ADD COLUMN IF NOT EXISTS resolved_date TIMESTAMP;
      ALTER TABLE vehicle_logs ADD COLUMN IF NOT EXISTS gas_level_start VARCHAR(10);
      ALTER TABLE vehicle_logs ADD COLUMN IF NOT EXISTS gas_level_end VARCHAR(10);
      ALTER TABLE vehicle_logs ADD COLUMN IF NOT EXISTS admin_notes TEXT
    `);

    // Driver applications (onboarding)
    await client.query(`
      CREATE TABLE IF NOT EXISTS driver_applications (
        id SERIAL PRIMARY KEY,
        full_name VARCHAR(100) NOT NULL,
        dob DATE,
        address TEXT,
        ssn_encrypted TEXT,
        dl_number VARCHAR(50),
        dl_expiration DATE,
        photo_id TEXT,
        ssn_card_photo TEXT,
        bank_name VARCHAR(100),
        routing_number VARCHAR(20),
        account_number VARCHAR(30),
        account_type VARCHAR(20),
        zelle_info VARCHAR(100),
        notes TEXT,
        status VARCHAR(20) DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    // Shifts definition
    await client.query(`
      CREATE TABLE IF NOT EXISTS shifts (
        id SERIAL PRIMARY KEY,
        name VARCHAR(100) NOT NULL,
        start_time VARCHAR(10),
        end_time VARCHAR(10),
        hours DECIMAL(4,1),
        base_pay DECIMAL(10,2),
        heavy_pay DECIMAL(10,2),
        heavy_days TEXT DEFAULT '',
        day_of_week INTEGER,
        category VARCHAR(50) DEFAULT 'regular',
        sort_order INTEGER DEFAULT 0,
        active BOOLEAN DEFAULT true,
        notes TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    // 'drivers' must exist BEFORE shift_assignments, which has an FK to it.
    // The full definition (with its ALTER TABLE column additions) appears further
    // down in the DRIVER SCHEDULING section; this is the identical CREATE hoisted up
    // so the FK below can resolve. Both are IF NOT EXISTS, so whichever runs first
    // wins and the other is a no-op.
    //
    // Without this, initDB aborts here on a FRESH database - the drivers table, the
    // seeded admin user and every table after this point are never created. It was
    // invisible on the live database only because those tables already existed.
    await client.query(`
      CREATE TABLE IF NOT EXISTS drivers (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id),
        name VARCHAR(100) NOT NULL,
        phone VARCHAR(20),
        email VARCHAR(100),
        hourly_rate DECIMAL(10,2) NOT NULL DEFAULT 16.50,
        overtime_rate DECIMAL(10,2),
        status VARCHAR(20) DEFAULT 'active',
        hired_date DATE DEFAULT CURRENT_DATE,
        notes TEXT,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Shift assignments (who works what shift on what date)
    await client.query(`
      CREATE TABLE IF NOT EXISTS shift_assignments (
        id SERIAL PRIMARY KEY,
        shift_id INTEGER REFERENCES shifts(id) ON DELETE CASCADE,
        driver_id INTEGER REFERENCES drivers(id) ON DELETE CASCADE,
        work_date DATE NOT NULL,
        status VARCHAR(20) DEFAULT 'assigned',
        pay_override DECIMAL(10,2),
        admin_confirmed BOOLEAN DEFAULT false,
        notes TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(shift_id, work_date)
      )
    `);

    // Shift requests from drivers
    await client.query(`
      CREATE TABLE IF NOT EXISTS shift_requests (
        id SERIAL PRIMARY KEY,
        shift_id INTEGER REFERENCES shifts(id) ON DELETE CASCADE,
        driver_name VARCHAR(100) NOT NULL,
        work_date DATE NOT NULL,
        status VARCHAR(20) DEFAULT 'pending',
        notes TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    // One-time: strip photo blobs already stored in order_history snapshots
    await client.query("UPDATE order_history SET previous_data = previous_data - 'photos' WHERE previous_data ? 'photos'");

    // Fix any Sunday pickup_dates to Saturday (business rule: no Sunday pickups)
    await client.query("UPDATE orders SET pickup_date = pickup_date - INTERVAL '1 day' WHERE EXTRACT(DOW FROM pickup_date) = 0");

    // Seed default shifts if empty
    const shiftCount = await client.query('SELECT COUNT(*) FROM shifts');
    if (parseInt(shiftCount.rows[0].count) === 0) {
      await client.query(`INSERT INTO shifts (name, start_time, end_time, hours, base_pay, heavy_pay, heavy_days, category, sort_order, notes) VALUES
        ('West AM', '7:30', '12:30', 5, 75, 80, '2,3', 'west', 1, 'Includes Morris pickup'),
        ('West PM', '14:00', '18:00', 4, 65, NULL, '', 'west', 2, 'West side last trip'),
        ('East AM', '7:00', '12:00', 5, 75, NULL, '', 'east', 3, 'East side + Skyblue/Riverside'),
        ('East PM', '12:30', '17:30', 5, 75, NULL, '', 'east', 4, 'East side + last trip upper west'),
        ('Morris PM', '16:30', '18:30', 2, 50, NULL, '', 'morris', 5, 'Morris/west side daily'),
        ('Laundry Day Fri', '10:30', '13:30', 3, 75, 100, '', 'laundry', 6, '<30 bags = $75, 30+ = $100'),
        ('Laundry Day Sat', '10:30', '13:30', 3, 75, 100, '', 'laundry', 7, '<30 bags = $75, 30+ = $100'),
        ('Schools/Other', NULL, NULL, NULL, NULL, NULL, '', 'other', 8, '$20/hr based on route times')
      `);
    }

    // =============================================
    // DRIVER SCHEDULING & PAY TABLES
    // =============================================
    await client.query(`
      CREATE TABLE IF NOT EXISTS drivers (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id),
        name VARCHAR(100) NOT NULL,
        phone VARCHAR(20),
        email VARCHAR(100),
        hourly_rate DECIMAL(10,2) NOT NULL DEFAULT 16.50,
        overtime_rate DECIMAL(10,2),
        status VARCHAR(20) DEFAULT 'active',
        hired_date DATE DEFAULT CURRENT_DATE,
        notes TEXT,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW()
      );
      ALTER TABLE drivers ADD COLUMN IF NOT EXISTS day_rate DECIMAL(10,2);
      ALTER TABLE drivers ADD COLUMN IF NOT EXISTS pay_type VARCHAR(20) DEFAULT 'hourly';
      ALTER TABLE drivers ADD COLUMN IF NOT EXISTS payment_method VARCHAR(20) DEFAULT 'cash';
      ALTER TABLE drivers ADD COLUMN IF NOT EXISTS dl_number VARCHAR(50);
      ALTER TABLE drivers ADD COLUMN IF NOT EXISTS dl_expiration DATE;
      ALTER TABLE drivers ADD COLUMN IF NOT EXISTS address TEXT;
      ALTER TABLE drivers ADD COLUMN IF NOT EXISTS ssn VARCHAR(20);
      ALTER TABLE drivers ADD COLUMN IF NOT EXISTS zelle_info VARCHAR(100);
      ALTER TABLE drivers ADD COLUMN IF NOT EXISTS documents JSONB DEFAULT '[]'::jsonb;
      CREATE TABLE IF NOT EXISTS routes (
        id SERIAL PRIMARY KEY,
        name VARCHAR(50) NOT NULL,
        description TEXT,
        active_days INTEGER[] DEFAULT '{1,2,3,4,5,6}',
        estimated_hours DECIMAL(4,2) DEFAULT 5.0,
        status VARCHAR(20) DEFAULT 'active',
        created_at TIMESTAMP DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS shift_templates (
        id SERIAL PRIMARY KEY,
        name VARCHAR(50) NOT NULL,
        start_time TIME NOT NULL,
        end_time TIME NOT NULL,
        created_at TIMESTAMP DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS schedule_assignments (
        id SERIAL PRIMARY KEY,
        driver_id INTEGER REFERENCES drivers(id) NOT NULL,
        route_id INTEGER REFERENCES routes(id) NOT NULL,
        shift_template_id INTEGER REFERENCES shift_templates(id) NOT NULL,
        day_of_week INTEGER NOT NULL,
        is_recurring BOOLEAN DEFAULT true,
        effective_date DATE DEFAULT CURRENT_DATE,
        end_date DATE,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(route_id, shift_template_id, day_of_week, effective_date)
      );
      CREATE TABLE IF NOT EXISTS schedule_exceptions (
        id SERIAL PRIMARY KEY,
        original_assignment_id INTEGER REFERENCES schedule_assignments(id),
        exception_date DATE NOT NULL,
        exception_type VARCHAR(20) NOT NULL,
        replacement_driver_id INTEGER REFERENCES drivers(id),
        reason TEXT,
        approved_by INTEGER REFERENCES users(id),
        approved_at TIMESTAMP,
        status VARCHAR(20) DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS time_entries (
        id SERIAL PRIMARY KEY,
        driver_id INTEGER REFERENCES drivers(id) NOT NULL,
        route_id INTEGER REFERENCES routes(id) NOT NULL,
        shift_template_id INTEGER REFERENCES shift_templates(id),
        work_date DATE NOT NULL,
        clock_in TIMESTAMP,
        clock_out TIMESTAMP,
        break_minutes INTEGER DEFAULT 0,
        total_hours DECIMAL(5,2),
        status VARCHAR(20) DEFAULT 'pending',
        notes TEXT,
        approved_by INTEGER REFERENCES users(id),
        approved_at TIMESTAMP,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS pay_periods (
        id SERIAL PRIMARY KEY,
        start_date DATE NOT NULL,
        end_date DATE NOT NULL,
        status VARCHAR(20) DEFAULT 'open',
        created_at TIMESTAMP DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS pay_records (
        id SERIAL PRIMARY KEY,
        pay_period_id INTEGER REFERENCES pay_periods(id) NOT NULL,
        driver_id INTEGER REFERENCES drivers(id) NOT NULL,
        regular_hours DECIMAL(5,2) DEFAULT 0,
        overtime_hours DECIMAL(5,2) DEFAULT 0,
        regular_pay DECIMAL(10,2) DEFAULT 0,
        overtime_pay DECIMAL(10,2) DEFAULT 0,
        bonuses DECIMAL(10,2) DEFAULT 0,
        gross_pay DECIMAL(10,2) DEFAULT 0,
        notes TEXT,
        status VARCHAR(20) DEFAULT 'draft',
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(pay_period_id, driver_id)
      );
    `);

    // Scheduling indexes
    await client.query(`
      CREATE INDEX IF NOT EXISTS idx_schedule_driver ON schedule_assignments(driver_id);
      CREATE INDEX IF NOT EXISTS idx_schedule_day ON schedule_assignments(day_of_week);
      CREATE INDEX IF NOT EXISTS idx_time_entries_date ON time_entries(work_date);
      CREATE INDEX IF NOT EXISTS idx_time_entries_driver ON time_entries(driver_id);
      CREATE INDEX IF NOT EXISTS idx_pay_records_period ON pay_records(pay_period_id);
      CREATE INDEX IF NOT EXISTS idx_exceptions_date ON schedule_exceptions(exception_date);
    `);

    // These two columns must be added BEFORE the branch below, not inside the else.
    // On a fresh database 'routes' is empty, so the if-branch runs and its INSERT
    // names has_shifts - a column that only got added in the else-branch. initDB
    // aborted here on any empty database.
    try { await client.query("ALTER TABLE routes ADD COLUMN IF NOT EXISTS has_shifts BOOLEAN DEFAULT false"); } catch (e) {}
    try { await client.query("ALTER TABLE routes ADD COLUMN IF NOT EXISTS requires_clock_in BOOLEAN DEFAULT false"); } catch (e) {}

    // Seed routes and shifts if empty
    const routeCheck = await client.query('SELECT COUNT(*) FROM routes');
    if (parseInt(routeCheck.rows[0].count) === 0) {
      await client.query(`
        INSERT INTO routes (name, description, active_days, has_shifts) VALUES
          ('East Cleaners', 'East Side Manhattan pickups/deliveries', '{1,2,3,4,5,6}', true),
          ('West Cleaners', 'West Side Manhattan pickups/deliveries', '{1,2,3,4,5,6}', true),
          ('Laundry Day', 'Laundry Day route', '{1,2,3,4,5,6}', false),
          ('Schools', 'School pickups/deliveries', '{1,5}', false),
          ('Sleepy', 'Sleepy route', '{1,2}', false),
          ('Panda', 'Panda route', '{1,5}', false)
      `);
    } else {
      // (has_shifts / requires_clock_in are added above, before this branch)
      // Migration: update existing East/West and add missing routes
      await client.query("UPDATE routes SET has_shifts = true WHERE name ILIKE '%east%' OR name ILIKE '%west%'");
      await client.query("UPDATE routes SET requires_clock_in = true WHERE name ILIKE '%panda%' OR name ILIKE '%school%' OR name ILIKE '%sleepy%'");
      const routeNames = ['East Cleaners','West Cleaners','Laundry Day','Schools','Sleepy','Panda'];
      const routeDays = {'Schools':'{1,5}','Sleepy':'{1,2}','Panda':'{1,5}'};
      for (const rn of routeNames) {
        const exists = await client.query("SELECT id FROM routes WHERE name ILIKE $1", [rn]);
        if (exists.rows.length === 0) {
          const hasShifts = rn.includes('Cleaners');
          const days = routeDays[rn] || '{1,2,3,4,5,6}';
          await client.query("INSERT INTO routes (name, has_shifts, active_days) VALUES ($1, $2, $3)", [rn, hasShifts, days]);
        } else if (routeDays[rn]) {
          await client.query("UPDATE routes SET active_days = $1 WHERE name ILIKE $2", [routeDays[rn], rn]);
        }
      }
    }
    const shiftCheck = await client.query('SELECT COUNT(*) FROM shift_templates');
    if (parseInt(shiftCheck.rows[0].count) === 0) {
      await client.query(`
        INSERT INTO shift_templates (name, start_time, end_time) VALUES
          ('AM', '06:00', '12:00'),
          ('PM', '12:00', '18:00'),
          ('Full Day', '07:30', '23:59')
      `);
    } else {
      // Migration: add Full Day if missing
      const fdCheck = await client.query("SELECT id FROM shift_templates WHERE name = 'Full Day'");
      if (fdCheck.rows.length === 0) {
        await client.query("INSERT INTO shift_templates (name, start_time, end_time) VALUES ('Full Day', '07:30', '23:59')");
      } else {
        await client.query("UPDATE shift_templates SET start_time='07:30', end_time='23:59' WHERE name='Full Day'");
      }
    }

    // Migration: add driver profile columns
    const driverCols = [
      ['pay_type', "VARCHAR(20) DEFAULT 'hourly'"],
      ['day_rate', 'DECIMAL(10,2)'],
      ['payment_method', "VARCHAR(20) DEFAULT 'cash'"],
      ['worker_type', "VARCHAR(10) DEFAULT '1099'"],
      ['legal_name', 'VARCHAR(200)'],
      ['dob', 'DATE'],
      ['address', 'TEXT'],
      ['dl_number', 'VARCHAR(100)'],
      ['tax_id', 'VARCHAR(100)'],
      ['tax_id_type', "VARCHAR(10) DEFAULT 'ssn'"],
      ['zelle_handle', 'VARCHAR(100)']
    ];
    for (const [col, def] of driverCols) {
      try {
        await client.query('ALTER TABLE drivers ADD COLUMN IF NOT EXISTS ' + col + ' ' + def);
      } catch(e) { /* column exists */ }
    }

    // Migration: lowercase all usernames for consistent login
    await client.query('UPDATE users SET username = LOWER(username) WHERE username != LOWER(username)');

    // Driver availability requests table
    await client.query(`
      CREATE TABLE IF NOT EXISTS driver_availability (
        id SERIAL PRIMARY KEY,
        driver_id INTEGER REFERENCES drivers(id) NOT NULL,
        work_date DATE NOT NULL,
        status VARCHAR(20) DEFAULT 'available',
        preferred_route_id INTEGER REFERENCES routes(id),
        preferred_shift VARCHAR(20),
        notes TEXT,
        confirmed BOOLEAN DEFAULT false,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(driver_id, work_date)
      )
    `);
    // Migration: add preferred_route_id if missing
    try { await client.query("ALTER TABLE driver_availability ADD COLUMN IF NOT EXISTS preferred_route_id INTEGER REFERENCES routes(id)"); } catch(e) {}
    // Migration: add admin_confirmed column
    try { await client.query("ALTER TABLE driver_availability ADD COLUMN IF NOT EXISTS admin_confirmed BOOLEAN DEFAULT false"); } catch(e) {}
    // Migration: add route_selections JSONB for multi-route support
    try { await client.query("ALTER TABLE driver_availability ADD COLUMN IF NOT EXISTS route_selections JSONB DEFAULT '[]'::jsonb"); } catch(e) {}
    // Migration: backfill route_selections from preferred_route_id
    try { await client.query(`
      UPDATE driver_availability SET route_selections = jsonb_build_array(
        jsonb_build_object('route_id', preferred_route_id, 'shift', preferred_shift)
      ) WHERE preferred_route_id IS NOT NULL AND (route_selections IS NULL OR route_selections = '[]'::jsonb)
    `); } catch(e) {}
    // Migration: add plain_password to users for admin visibility
    try { await client.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS plain_password VARCHAR(255)"); } catch(e) {}
    // Migration: add permissions JSONB to users for granular access control
    try { await client.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS permissions JSONB DEFAULT '[]'::jsonb"); } catch(e) {}

    // =============================================
    // END DRIVER SCHEDULING TABLES
    // =============================================

    const userCheck = await client.query('SELECT COUNT(*) FROM users');
    if (parseInt(userCheck.rows[0].count) === 0) {
      const adminHash = await bcrypt.hash('admin123', 10);
      const attendantHash = await bcrypt.hash('webster123', 10);
      await client.query('INSERT INTO users (username, password, role) VALUES ($1, $2, $3), ($4, $5, $6)',
        ['admin', adminHash, 'admin', 'webster', attendantHash, 'attendant']);
    }

    const settingsCheck = await client.query('SELECT COUNT(*) FROM settings');
    if (parseInt(settingsCheck.rows[0].count) === 0) {
      await client.query('INSERT INTO settings (key, value) VALUES ($1, $2), ($3, $4)',
        ['sameDayMult', '1.0', 'defaultRate', '0.65']);
    }

    // Seed default staff names
    const staffCheck = await client.query('SELECT COUNT(*) FROM staff_names');
    if (parseInt(staffCheck.rows[0].count) === 0) {
      await client.query("INSERT INTO staff_names (name) VALUES ('TG'), ('NG'), ('Roma'), ('Soco'), ('Anna'), ('Mario'), ('Boris') ON CONFLICT DO NOTHING");
    }

    console.log('Database initialized (including driver scheduling tables)');
  } catch (err) {
    console.error('DB init error:', err);
  } finally {
    client.release();
  }
}

// Auth routes
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const result = await pool.query('SELECT * FROM users WHERE username = $1', [username.toLowerCase()]);
    if (result.rows.length === 0) return res.status(401).json({ error: 'Invalid credentials' });
    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });
    const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    // Find linked driver if any
    let driver_id = null;
    if (user.role === 'driver') {
      const dResult = await pool.query('SELECT id FROM drivers WHERE user_id = $1', [user.id]);
      if (dResult.rows.length > 0) driver_id = dResult.rows[0].id;
    }
    // Build permissions: admin=all, driver=schedule+stored, others=stored permissions
    const ALL_PERMS = ['orders','cleaners','extras','invoices','payments','reports','errors','schedule','settings'];
    let perms;
    if (user.role === 'admin') perms = ALL_PERMS;
    else if (user.role === 'driver') {
      const driverPerms = user.permissions || [];
      perms = ['schedule'].concat(driverPerms.filter(p => p !== 'schedule'));
    }
    else perms = user.permissions || ['orders'];
    res.json({ token, user: { id: user.id, username: user.username, role: user.role, driver_id, permissions: perms } });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/me', authenticate, async (req, res) => {
  try {
    const userResult = await pool.query('SELECT id, username, role, permissions FROM users WHERE id = $1', [req.user.id]);
    const user = userResult.rows[0] || req.user;
    let driver_id = null;
    if (user.role === 'driver') {
      const dResult = await pool.query('SELECT id FROM drivers WHERE user_id = $1', [user.id]);
      if (dResult.rows.length > 0) driver_id = dResult.rows[0].id;
    }
    const ALL_PERMS = ['orders','cleaners','extras','invoices','payments','reports','errors','schedule','settings'];
    let perms;
    if (user.role === 'admin') perms = ALL_PERMS;
    else if (user.role === 'driver') {
      const driverPerms = user.permissions || [];
      perms = ['schedule'].concat(driverPerms.filter(p => p !== 'schedule'));
    }
    else perms = user.permissions || ['orders'];
    res.json({ user: { id: user.id, username: user.username, role: user.role, driver_id, permissions: perms } });
  } catch(e) {
    res.json({ user: req.user });
  }
});

// Orders routes
app.get('/api/orders', authenticate, async (req, res) => {
  try {
    const { cleaner_id, start_date, end_date, limit = 1500, search } = req.query;
    let query = 'SELECT o.id, o.order_num, o.cleaner_id, o.weight, o.service_type, o.pickup_date, o.bag_color, o.extras, o.notes, o.staff_name, o.price_adjustment, o.customer_address, o.customer_apt, o.created_at, o.updated_at, o.deleted_at, COALESCE(jsonb_array_length(o.photos),0) AS photo_count FROM orders o';
    const params = [];
    const conditions = ['o.deleted_at IS NULL'];

    // Drivers only see their own orders
    if (req.user.role === 'driver') {
      params.push(req.user.username);
      conditions.push(`LOWER(o.staff_name) = $${params.length}`);
    }

    if (search) {
      query = `SELECT o.id, o.order_num, o.cleaner_id, o.weight, o.service_type, o.pickup_date, o.bag_color, o.extras, o.notes, o.staff_name, o.price_adjustment, o.customer_address, o.customer_apt, o.created_at, o.updated_at, o.deleted_at, COALESCE(jsonb_array_length(o.photos),0) AS photo_count FROM orders o LEFT JOIN cleaners c ON o.cleaner_id = c.id`;
      params.push('%' + search + '%');
      conditions.push(`(o.order_num ILIKE $${params.length} OR c.name ILIKE $${params.length} OR o.customer_address ILIKE $${params.length} OR o.customer_apt ILIKE $${params.length} OR o.notes ILIKE $${params.length})`);
    }

    if (cleaner_id) {
      params.push(cleaner_id);
      conditions.push(`o.cleaner_id = $${params.length}`);
    }
    if (start_date) {
      params.push(start_date);
      conditions.push(`o.pickup_date >= $${params.length}`);
    }
    if (end_date) {
      params.push(end_date);
      conditions.push(`o.pickup_date <= $${params.length}`);
    }

    if (conditions.length > 0) query += ' WHERE ' + conditions.join(' AND ');
    query += ' ORDER BY o.pickup_date DESC, o.created_at DESC';
    params.push(limit);
    query += ` LIMIT $${params.length}`;

    const result = await pool.query(query, params);
    res.json(result.rows);
  } catch (err) {
    console.error('Get orders error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/orders', authenticate, async (req, res) => {
  let { order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt } = req.body;
  try {
    // Auto-assign order number if blank (for address-based cleaners like Laundry Day)
    if (!order_num || order_num.trim() === '') {
      const maxResult = await pool.query(
        "SELECT order_num FROM orders WHERE cleaner_id = $1 AND order_num ~ '^[0-9]+$' AND deleted_at IS NULL ORDER BY CAST(order_num AS INTEGER) DESC LIMIT 1",
        [cleaner_id]
      );
      if (maxResult.rows.length > 0) {
        order_num = String(parseInt(maxResult.rows[0].order_num) + 1);
      } else {
        order_num = '1000';
      }
    }
    // Sunday orders → Saturday
    if(pickup_date){var pd=new Date(pickup_date+'T12:00:00');if(pd.getDay()===0){pd.setDate(pd.getDate()-1);pickup_date=pd.toISOString().split('T')[0]}}
    const result = await pool.query(
      `INSERT INTO orders (order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt) 
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING *`,
      [order_num, cleaner_id, weight || 0, service_type || '24-hour', pickup_date, bag_color || 'White', extras || [], notes, staff_name, price_adjustment || 0, customer_address || null, customer_apt || null]
    );
    res.json(result.rows[0]);
  } catch (err) {
    console.error('Create order error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/orders/import', authenticate, async (req, res) => {
  const { orders } = req.body;
  let imported = 0, skipped = 0;
  for (const o of orders) {
    try {
      await pool.query(
        `INSERT INTO orders (order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [o.order_num, o.cleaner_id, o.weight, o.service_type, o.pickup_date, o.bag_color || 'White', o.extras || [], o.notes || '', o.staff_name || '']
      );
      imported++;
    } catch (e) { skipped++; }
  }
  res.json({ imported, skipped });
});

app.put('/api/orders/:id', authenticate, async (req, res) => {
  const { id } = req.params;
  let { order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt } = req.body;
  // Sunday orders → Saturday
  if(pickup_date){var pd=new Date(pickup_date+'T12:00:00');if(pd.getDay()===0){pd.setDate(pd.getDate()-1);pickup_date=pd.toISOString().split('T')[0]}}
  try {
    // Save previous state to history
    const prev = await pool.query('SELECT id, order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt, created_at FROM orders WHERE id = $1', [id]);
    if (prev.rows.length > 0) var _p = prev.rows[0]; if (_p) delete _p.photos;
      await pool.query('INSERT INTO order_history (order_id, action, previous_data, changed_by) VALUES ($1, $2, $3, $4)', [id, 'edit', JSON.stringify(_p), req.user.username]);
    const result = await pool.query(
      `UPDATE orders SET order_num=$1, cleaner_id=$2, weight=$3, service_type=$4, pickup_date=$5, bag_color=$6, extras=$7, notes=$8, staff_name=$9, price_adjustment=$10, customer_address=$11, customer_apt=$12, updated_at=CURRENT_TIMESTAMP WHERE id=$13 RETURNING *`,
      [order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras || [], notes, staff_name, price_adjustment || 0, customer_address || null, customer_apt || null, id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Order not found' });
    res.json(result.rows[0]);
  } catch (err) {
    console.error('Update order error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/orders/:id', authenticate, async (req, res) => {
  try {
    // Save to history before soft-deleting
    const order = await pool.query('SELECT id, order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt, created_at FROM orders WHERE id = $1', [req.params.id]);
    if (order.rows.length === 0) return res.status(404).json({ error: 'Order not found' });
    await pool.query('INSERT INTO order_history (order_id, action, previous_data, changed_by) VALUES ($1, $2, $3, $4)',
      [req.params.id, 'delete', JSON.stringify(order.rows[0]), req.user.username]);
    await pool.query('UPDATE orders SET deleted_at = CURRENT_TIMESTAMP WHERE id = $1', [req.params.id]);
    res.json({ success: true, deleted: order.rows[0] });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Undo last delete - restore soft-deleted order
app.post('/api/orders/:id/restore', authenticate, async (req, res) => {
  try {
    const result = await pool.query('UPDATE orders SET deleted_at = NULL WHERE id = $1 RETURNING *', [req.params.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Order not found' });
    await pool.query('INSERT INTO order_history (order_id, action, changed_by) VALUES ($1, $2, $3)', [req.params.id, 'restore', req.user.username]);
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Get recent order history (for undo/recall)
app.get('/api/order-history', authenticate, async (req, res) => {
  const { date } = req.query;
  try {
    let query = 'SELECT oh.*, o.order_num, o.cleaner_id, o.pickup_date, o.weight FROM order_history oh LEFT JOIN orders o ON oh.order_id = o.id';
    const params = [];
    if (date) { params.push(date); query += " WHERE DATE(oh.created_at) = $1"; }
    query += ' ORDER BY oh.created_at DESC LIMIT 50';
    const result = await pool.query(query, params);
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Order photos - upload (accepts base64 image, compresses on client)
// Attaching a photo, optionally billing the item it shows.
//
// add_extra_id makes the photo and the charge land TOGETHER, in one transaction.
// Doing it as two calls from the browser meant a dropped connection between them
// could leave a photographed comforter unbilled, or a charge with no proof behind it.
app.post('/api/orders/:id/photos', authenticate, async (req, res) => {
  const { image, label, add_extra_id } = req.body;
  if (!image) return res.status(400).json({ error: 'image required' });
  const client = await pool.connect();
  try {
    // Upload to cloud storage BEFORE opening the transaction - it is the slow part and
    // should not hold a database lock.
    const entry = { label: label || '', uploaded_at: new Date().toISOString(), uploaded_by: req.user.username };
    if (R2.enabled) {
      try { entry.url = await r2Upload(image, 'orders/' + req.params.id); }
      catch (e) { r2Fail(e); entry.data = image; entry.fallback = true; }
    } else { entry.data = image; }

    await client.query('BEGIN');
    const order = await client.query(
      'SELECT id, order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt, created_at, photos FROM orders WHERE id = $1 FOR UPDATE',
      [req.params.id]);
    if (order.rows.length === 0) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Order not found' }); }

    const row = order.rows[0];
    const photos = row.photos || [];
    photos.push(entry);

    let extras = row.extras || [];
    const extraId = parseInt(add_extra_id);
    if (!isNaN(extraId)) {
      const ok = await client.query('SELECT id FROM extras WHERE id = $1', [extraId]);
      if (ok.rows.length) {
        // Audit it exactly like a normal edit, so Undo and the history trail include
        // charges added this way.
        const prevData = Object.assign({}, row); delete prevData.photos;
        await client.query(
          'INSERT INTO order_history (order_id, action, previous_data, changed_by) VALUES ($1, $2, $3, $4)',
          [req.params.id, 'edit', JSON.stringify(prevData), req.user.username]);
        extras = extras.concat([extraId]);
      }
    }

    const upd = await client.query(
      'UPDATE orders SET photos = $1::jsonb, extras = $2, updated_at = CURRENT_TIMESTAMP WHERE id = $3 RETURNING extras',
      [JSON.stringify(photos), extras, req.params.id]);
    await client.query('COMMIT');

    res.json({ success: true, count: photos.length, extras: upd.rows[0].extras,
      storedIn: entry.url ? 'r2' : 'database',
      warning: entry.fallback ? 'Cloud storage unavailable - photo saved to database instead. Tell your admin.' : undefined });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Photo upload error:', err);
    res.status(500).json({ error: 'Server error' });
  } finally {
    client.release();
  }
});

// Order photos - get
app.get('/api/orders/:id/photos', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT photos FROM orders WHERE id = $1', [req.params.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Order not found' });
    res.json(result.rows[0].photos || []);
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Order photos - delete one by index
// Removing a photo, optionally taking its charge back off in the same transaction.
// ?remove_extra_id=<id> drops ONE occurrence of that extra.
app.delete('/api/orders/:id/photos/:index', authenticate, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const order = await client.query(
      'SELECT id, order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt, created_at, photos FROM orders WHERE id = $1 FOR UPDATE',
      [req.params.id]);
    if (order.rows.length === 0) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Order not found' }); }

    const row = order.rows[0];
    const photos = row.photos || [];
    const idx = parseInt(req.params.index);
    if (isNaN(idx) || idx < 0 || idx >= photos.length) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Invalid photo index' }); }
    const removed = photos.splice(idx, 1)[0];

    let extras = row.extras || [];
    const extraId = parseInt(req.query.remove_extra_id);
    if (!isNaN(extraId)) {
      const at = extras.indexOf(extraId);
      if (at > -1) {
        const prevData = Object.assign({}, row); delete prevData.photos;
        await client.query(
          'INSERT INTO order_history (order_id, action, previous_data, changed_by) VALUES ($1, $2, $3, $4)',
          [req.params.id, 'edit', JSON.stringify(prevData), req.user.username]);
        extras = extras.slice(); extras.splice(at, 1);
      }
    }

    const upd = await client.query(
      'UPDATE orders SET photos = $1::jsonb, extras = $2, updated_at = CURRENT_TIMESTAMP WHERE id = $3 RETURNING extras',
      [JSON.stringify(photos), extras, req.params.id]);
    await client.query('COMMIT');

    // Only after the row is safely committed - a failed cloud delete must not roll
    // back a change the database has already accepted.
    if (removed && removed.url) r2Delete(removed.url);
    res.json({ success: true, count: photos.length, extras: upd.rows[0].extras });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Photo delete error:', err);
    res.status(500).json({ error: 'Server error' });
  } finally {
    client.release();
  }
});

// Photo cleanup - purge photos older than retention days
async function cleanupOldPhotos() {
  try {
    const settingResult = await pool.query("SELECT value FROM settings WHERE key = 'photoRetentionDays'");
    const retentionDays = settingResult.rows.length > 0 ? parseInt(settingResult.rows[0].value) : 45;

    // Filter entirely in SQL so photo blobs never enter Node's memory.
    // Processed in small batches to keep each statement light.
    let totalCleaned = 0;
    for (let pass = 0; pass < 40; pass++) {
      const result = await pool.query(
        `WITH batch AS (
           SELECT id FROM orders
           WHERE photos IS NOT NULL
             AND jsonb_array_length(photos) > 0
             AND EXISTS (
               SELECT 1 FROM jsonb_array_elements(photos) e
               WHERE (e->>'uploaded_at')::timestamptz <= NOW() - ($1 || ' days')::interval
             )
           LIMIT 200
         )
         UPDATE orders o SET photos = COALESCE((
           SELECT jsonb_agg(e) FROM jsonb_array_elements(o.photos) e
           WHERE (e->>'uploaded_at')::timestamptz > NOW() - ($1 || ' days')::interval
         ), '[]'::jsonb)
         FROM batch WHERE o.id = batch.id
         RETURNING o.id`,
        [String(retentionDays)]
      );
      if (result.rows.length === 0) break;
      totalCleaned += result.rows.length;
    }
    if (totalCleaned > 0) console.log(`Photo cleanup: trimmed ${totalCleaned} orders past ${retentionDays} days`);
  } catch (err) { console.error('Photo cleanup error:', err); }
}

async function cleanupOrderHistory() {
  try {
    const settingResult = await pool.query("SELECT value FROM settings WHERE key = 'photoRetentionDays'");
    const retentionDays = settingResult.rows.length > 0 ? parseInt(settingResult.rows[0].value) : 45;
    const result = await pool.query(
      `DELETE FROM order_history
       WHERE id IN (
         SELECT id FROM order_history
         WHERE created_at < NOW() - ($1 || ' days')::interval
         LIMIT 5000
       ) RETURNING id`,
      [String(retentionDays)]
    );
    if (result.rows.length > 0) console.log(`Order history cleanup: removed ${result.rows.length} entries past ${retentionDays} days`);
  } catch (err) { console.error('Order history cleanup error:', err); }
}

app.delete('/api/orders/clear-all', authenticate, adminOnly, async (req, res) => {
  try {
    const result = await pool.query('DELETE FROM orders');
    res.json({ deleted: result.rowCount });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/orders/export', authenticate, requirePerm('orders'), async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT o.id, o.order_num, o.cleaner_id, o.weight, o.service_type, o.pickup_date, o.bag_color, o.extras, o.notes, o.staff_name, o.price_adjustment, o.customer_address, o.customer_apt, c.name as cleaner_name, c.rate as rate_per_lb, c.route 
      FROM orders o LEFT JOIN cleaners c ON o.cleaner_id = c.id 
      ORDER BY o.pickup_date DESC, o.created_at DESC
    `);
    const extrasResult = await pool.query('SELECT * FROM extras');
    const extrasMap = {};
    extrasResult.rows.forEach(e => { extrasMap[e.id] = e; });
    const orders = result.rows.map(o => {
      const extrasTotal = (o.extras || []).reduce((sum, id) => sum + parseFloat(extrasMap[id]?.price || 0), 0);
      const base = parseFloat(o.weight) * parseFloat(o.rate_per_lb || 0);
      return { ...o, extras: (o.extras || []).map(id => extrasMap[id]?.name).join(', '), extras_total: extrasTotal, total: base + extrasTotal + parseFloat(o.price_adjustment || 0) };
    });
    res.json({ orders });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/orders/find-duplicates', authenticate, async (req, res) => {
  const { cleaner_id, start_date, end_date } = req.query;
  try {
    const result = await pool.query(`
      SELECT order_num, COUNT(*) as count FROM orders 
      WHERE cleaner_id = $1 AND pickup_date >= $2 AND pickup_date <= $3 
      AND order_num IS NOT NULL AND order_num != '' AND deleted_at IS NULL
      GROUP BY order_num HAVING COUNT(*) > 1
    `, [cleaner_id, start_date, end_date]);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Check if order number is a duplicate for this cleaner
app.get('/api/orders/check-duplicate', authenticate, async (req, res) => {
  const { order_num, cleaner_id, exclude_id } = req.query;
  if (!order_num || order_num.trim() === '') return res.json({ isDuplicate: false, existingOrder: null });
  try {
    let query = 'SELECT id, pickup_date FROM orders WHERE order_num = $1 AND cleaner_id = $2 AND deleted_at IS NULL';
    const params = [order_num, cleaner_id];
    if (exclude_id) { query += ' AND id != $3'; params.push(exclude_id); }
    query += ' LIMIT 1';
    const result = await pool.query(query, params);
    res.json({ isDuplicate: result.rows.length > 0, existingOrder: result.rows[0] || null });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Check if order number is in sequence — finds nearest number in same sequence cluster
// Reference numbers for the order form: last entries, plus numeric neighbors when editing
app.get('/api/orders/recent-nums', authenticate, async (req, res) => {
  const { cleaner_id, exclude_id, order_num } = req.query;
  if (!cleaner_id) return res.json({ recent: [], before: null, after: null });
  try {
    const params = [cleaner_id];
    let excl = '';
    if (exclude_id) { params.push(exclude_id); excl = ' AND id <> $2'; }
    const recent = await pool.query(
      'SELECT order_num, pickup_date FROM orders WHERE cleaner_id = $1 AND deleted_at IS NULL' + excl +
      ' ORDER BY created_at DESC LIMIT 3', params);

    let before = null, after = null;
    const n = parseInt(String(order_num || '').replace(/\D/g, ''));
    if (!isNaN(n)) {
      const nb = await pool.query(
        "SELECT order_num, pickup_date FROM orders WHERE cleaner_id = $1 AND deleted_at IS NULL" + excl +
        " AND order_num ~ '^[0-9]+$' AND CAST(order_num AS BIGINT) < " + n +
        " ORDER BY CAST(order_num AS BIGINT) DESC LIMIT 1", params);
      const na = await pool.query(
        "SELECT order_num, pickup_date FROM orders WHERE cleaner_id = $1 AND deleted_at IS NULL" + excl +
        " AND order_num ~ '^[0-9]+$' AND CAST(order_num AS BIGINT) > " + n +
        " ORDER BY CAST(order_num AS BIGINT) ASC LIMIT 1", params);
      before = nb.rows[0] || null; after = na.rows[0] || null;
    }
    // Same pickup date: last entered, plus nearest lower number when editing
    let sameDay = null, sameDayCount = 0, sameDayList = [];
    const pd = req.query.pickup_date;
    if (pd && /^\d{4}-\d{2}-\d{2}$/.test(pd)) {
      const dp = params.concat([pd]);
      const di = '$' + dp.length;
      const cnt = await pool.query(
        'SELECT COUNT(*)::int AS n FROM orders WHERE cleaner_id = $1 AND deleted_at IS NULL' + excl + ' AND pickup_date = ' + di, dp);
      sameDayCount = cnt.rows[0].n;
      let sd;
      if (exclude_id && !isNaN(n)) {
        sd = await pool.query(
          "SELECT order_num, pickup_date FROM orders WHERE cleaner_id = $1 AND deleted_at IS NULL" + excl +
          " AND pickup_date = " + di + " AND order_num ~ '^[0-9]+$' AND CAST(order_num AS BIGINT) < " + n +
          " ORDER BY CAST(order_num AS BIGINT) DESC LIMIT 1", dp);
      } else {
        sd = await pool.query(
          'SELECT order_num, pickup_date FROM orders WHERE cleaner_id = $1 AND deleted_at IS NULL' + excl +
          ' AND pickup_date = ' + di + ' ORDER BY created_at DESC LIMIT 1', dp);
      }
      sameDay = sd.rows[0] || null;
      const lst = await pool.query(
        'SELECT order_num FROM orders WHERE cleaner_id = $1 AND deleted_at IS NULL' + excl +
        ' AND pickup_date = ' + di + ' ORDER BY created_at LIMIT 60', dp);
      sameDayList = lst.rows.map(r => r.order_num);
    }
    res.json({ recent: recent.rows, before, after, sameDay, sameDayCount, sameDayList });
  } catch (err) { console.error('recent-nums error:', err); res.json({ recent: [], before: null, after: null, sameDay: null, sameDayCount: 0, sameDayList: [] }); }
});

app.get('/api/orders/check-sequence', authenticate, async (req, res) => {
  const { order_num, cleaner_id } = req.query;
  try {
    const inputNum = parseInt(String(order_num).replace(/\D/g, ''));
    if (isNaN(inputNum)) return res.json({ isOutOfSequence: false });

    // Get all order numbers for this cleaner (recent 500)
    const result = await pool.query(
      'SELECT order_num FROM orders WHERE cleaner_id = $1 AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 500', [cleaner_id]
    );
    const allNums = result.rows.map(r => parseInt(String(r.order_num).replace(/\D/g, ''))).filter(n => !isNaN(n) && n !== inputNum);
    if (allNums.length === 0) return res.json({ isOutOfSequence: false });

    // Find the nearest existing order number to the entered one
    let nearest = null;
    let nearestDist = Infinity;
    for (const n of allNums) {
      const dist = Math.abs(n - inputNum);
      if (dist < nearestDist) { nearestDist = dist; nearest = n; }
    }

    // If the nearest number is within 10, it's in sequence — no warning
    const isOutOfSequence = nearestDist > 50;
    res.json({ isOutOfSequence, lastOrderNum: nearest, difference: nearestDist });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Cleaners routes
app.get('/api/cleaners', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM cleaners ORDER BY name');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/cleaners', authenticate, requirePerm('cleaners'), async (req, res) => {
  const { name, address, rate, route, min_weight, congestion_zone, congestion_rate, delivery_charge, delivery_rate, has_addresses, billing_cycle, settles_monthly, cycle_weeks, cycle_anchor, ticket_format, dba_name, dba_address, dba_phone, print_invoice, flat_monthly_rate, flat_rate_services, invoice_series_next } = req.body;
  try {
    const result = await pool.query(
      'INSERT INTO cleaners (name, address, rate, route, min_weight, congestion_zone, congestion_rate, delivery_charge, delivery_rate, has_addresses, billing_cycle, settles_monthly, cycle_weeks, cycle_anchor, ticket_format, dba_name, dba_address, dba_phone, print_invoice, flat_monthly_rate, flat_rate_services, invoice_series_next) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22) RETURNING *',
      // rate reaches Postgres as a numeric. An empty box arrives as '' and the cast
      // fails with a 500 that looks like the app "losing" the save. A flat-rate
      // customer legitimately has no $/lb, so an absent rate means 0, not an error.
      [name, address, (parseFloat(rate) || 0), route || 'east', min_weight || 10, congestion_zone || false, congestion_rate || 5.00, delivery_charge || false, parseFloat(delivery_rate) || 0, has_addresses || false, billing_cycle || 'weekly', settles_monthly || false, (cycle_weeks === undefined || cycle_weeks === null || cycle_weeks === '') ? 4 : parseInt(cycle_weeks), cycle_anchor || null, ticket_format || null, dba_name || null, dba_address || null, dba_phone || null, print_invoice === false ? false : true, parseFloat(flat_monthly_rate) > 0 ? parseFloat(flat_monthly_rate) : null, flat_rate_services || null, parseInt(invoice_series_next) > 0 ? parseInt(invoice_series_next) : null]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/cleaners/:id', authenticate, requirePerm('cleaners'), async (req, res) => {
  const { id } = req.params;
  const { name, address, rate, route, min_weight, congestion_zone, congestion_rate, delivery_charge, delivery_rate, has_addresses, billing_cycle, settles_monthly, cycle_weeks, cycle_anchor, ticket_format, dba_name, dba_address, dba_phone, print_invoice, flat_monthly_rate, flat_rate_services, invoice_series_next } = req.body;
  try {
    const result = await pool.query(
      'UPDATE cleaners SET name=$1, address=$2, rate=$3, route=$4, min_weight=$5, congestion_zone=$6, congestion_rate=$7, delivery_charge=$8, delivery_rate=$9, has_addresses=$10, billing_cycle=$11, settles_monthly=$12, cycle_weeks=$13, cycle_anchor=$14, ticket_format=$15, dba_name=$16, dba_address=$17, dba_phone=$18, print_invoice=$19, flat_monthly_rate=$20, flat_rate_services=$21, invoice_series_next=$22 WHERE id=$23 RETURNING *',
      [name, address, (parseFloat(rate) || 0), route, ((min_weight === undefined || min_weight === null || min_weight === '') ? 10 : parseFloat(min_weight)), congestion_zone || false, congestion_rate || 5.00, delivery_charge || false, parseFloat(delivery_rate) || 0, has_addresses || false, billing_cycle || 'weekly', settles_monthly || false, (cycle_weeks === undefined || cycle_weeks === null || cycle_weeks === '') ? 4 : parseInt(cycle_weeks), cycle_anchor || null, ticket_format || null, dba_name || null, dba_address || null, dba_phone || null, print_invoice === false ? false : true, parseFloat(flat_monthly_rate) > 0 ? parseFloat(flat_monthly_rate) : null, flat_rate_services || null, parseInt(invoice_series_next) > 0 ? parseInt(invoice_series_next) : null, id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Cleaner not found' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/cleaners/:id', authenticate, requirePerm('cleaners'), async (req, res) => {
  try {
    const orderCheck = await pool.query('SELECT COUNT(*) FROM orders WHERE cleaner_id = $1', [req.params.id]);
    if (parseInt(orderCheck.rows[0].count) > 0) return res.status(400).json({ error: 'Cannot delete cleaner with existing orders' });
    await pool.query('DELETE FROM cleaners WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Cleaner extras routes
app.get('/api/cleaner-extras', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM cleaner_extras');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Routes matching frontend calls: /api/cleaners/:id/extras
app.get('/api/cleaners/:cleaner_id/extras', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM cleaner_extras WHERE cleaner_id = $1', [req.params.cleaner_id]);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/cleaners/:cleaner_id/extras', authenticate, requirePerm('cleaners'), async (req, res) => {
  const { extra_id, custom_price } = req.body;
  try {
    const result = await pool.query(
      'INSERT INTO cleaner_extras (cleaner_id, extra_id, custom_price) VALUES ($1, $2, $3) ON CONFLICT (cleaner_id, extra_id) DO UPDATE SET custom_price = $3 RETURNING *',
      [req.params.cleaner_id, extra_id, custom_price]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/cleaners/:cleaner_id/extras/:extra_id', authenticate, requirePerm('cleaners'), async (req, res) => {
  try {
    await pool.query('DELETE FROM cleaner_extras WHERE cleaner_id = $1 AND extra_id = $2', [req.params.cleaner_id, req.params.extra_id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/cleaner-extras', authenticate, requirePerm('cleaners'), async (req, res) => {
  const { cleaner_id, extra_id, custom_price } = req.body;
  try {
    const result = await pool.query(
      'INSERT INTO cleaner_extras (cleaner_id, extra_id, custom_price) VALUES ($1, $2, $3) ON CONFLICT (cleaner_id, extra_id) DO UPDATE SET custom_price = $3 RETURNING *',
      [cleaner_id, extra_id, custom_price]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/cleaner-extras/:cleaner_id/:extra_id', authenticate, requirePerm('cleaners'), async (req, res) => {
  try {
    await pool.query('DELETE FROM cleaner_extras WHERE cleaner_id = $1 AND extra_id = $2', [req.params.cleaner_id, req.params.extra_id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Staff names routes
app.get('/api/staff-names', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM staff_names ORDER BY name');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/staff-names', authenticate, adminOnly, async (req, res) => {
  const { name } = req.body;
  if (!name || !name.trim()) return res.status(400).json({ error: 'Name required' });
  try {
    const result = await pool.query('INSERT INTO staff_names (name) VALUES ($1) RETURNING *', [name.trim()]);
    res.json(result.rows[0]);
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Name already exists' });
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/staff-names/:id', authenticate, adminOnly, async (req, res) => {
  try {
    await pool.query('DELETE FROM staff_names WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Get next sequential order number for a cleaner (used by address-based cleaners)
app.get('/api/orders/next-number/:cleaner_id', authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT order_num FROM orders WHERE cleaner_id = $1 AND order_num ~ '^[0-9]+$' ORDER BY CAST(order_num AS INTEGER) DESC LIMIT 1",
      [req.params.cleaner_id]
    );
    const lastNum = result.rows.length > 0 ? parseInt(result.rows[0].order_num) : 999;
    res.json({ next: String(lastNum + 1) });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Check if address+apt already has an order this week for this cleaner
app.get('/api/orders/check-address', authenticate, async (req, res) => {
  const { cleaner_id, address, apt, pickup_date, exclude_id } = req.query;
  if (!cleaner_id || !address || !pickup_date) return res.json({ isDuplicate: false });
  try {
    // Find Mon-Sat week boundaries for the pickup date
    const d = new Date(pickup_date + 'T12:00:00');
    const dow = d.getDay();
    const mon = new Date(d); mon.setDate(d.getDate() - (dow === 0 ? 6 : dow - 1));
    const sat = new Date(mon); sat.setDate(mon.getDate() + 5);
    const monStr = mon.toISOString().split('T')[0];
    const satStr = sat.toISOString().split('T')[0];

    let query = `SELECT id, order_num, pickup_date, customer_address, customer_apt FROM orders 
      WHERE cleaner_id = $1 AND deleted_at IS NULL AND LOWER(TRIM(customer_address)) = LOWER(TRIM($2))
      AND LOWER(TRIM(COALESCE(customer_apt,''))) = LOWER(TRIM($3))
      AND pickup_date >= $4 AND pickup_date <= $5`;
    const params = [cleaner_id, address, apt || '', monStr, satStr];
    if (exclude_id) { query += ' AND id != $6'; params.push(exclude_id); }
    query += ' LIMIT 1';

    const result = await pool.query(query, params);
    res.json({ isDuplicate: result.rows.length > 0, existingOrder: result.rows[0] || null, weekStart: monStr, weekEnd: satStr });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Cleaner addresses routes
app.get('/api/cleaner-addresses/:cleaner_id', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM cleaner_addresses WHERE cleaner_id = $1 ORDER BY address', [req.params.cleaner_id]);
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/cleaner-addresses', authenticate, requirePerm('cleaners'), async (req, res) => {
  const { cleaner_id, address, apt } = req.body;
  if (!cleaner_id || !address) return res.status(400).json({ error: 'cleaner_id and address required' });
  try {
    const result = await pool.query('INSERT INTO cleaner_addresses (cleaner_id, address, apt) VALUES ($1, $2, $3) RETURNING *', [cleaner_id, address.trim(), (apt||'').trim()]);
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/cleaner-addresses/bulk', authenticate, requirePerm('cleaners'), async (req, res) => {
  const { cleaner_id, addresses } = req.body;
  if (!cleaner_id || !addresses || !addresses.length) return res.status(400).json({ error: 'cleaner_id and addresses required' });
  try {
    const added = [];
    for (const a of addresses) {
      const result = await pool.query('INSERT INTO cleaner_addresses (cleaner_id, address, apt) VALUES ($1, $2, $3) RETURNING *', [cleaner_id, (a.address||'').trim(), (a.apt||'').trim()]);
      added.push(result.rows[0]);
    }
    res.json(added);
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

app.put('/api/cleaner-addresses/:id', authenticate, requirePerm('cleaners'), async (req, res) => {
  const { address, apt } = req.body;
  try {
    const result = await pool.query('UPDATE cleaner_addresses SET address=$1, apt=$2 WHERE id=$3 RETURNING *', [address.trim(), (apt||'').trim(), req.params.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Not found' });
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/cleaner-addresses/:id', authenticate, requirePerm('cleaners'), async (req, res) => {
  try {
    await pool.query('DELETE FROM cleaner_addresses WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Extras routes
app.get('/api/extras', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM extras ORDER BY category, name');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/extras', authenticate, requirePerm('extras'), async (req, res) => {
  const { name, price, category, counts_as_laundry } = req.body;
  try {
    const result = await pool.query('INSERT INTO extras (name, price, category, counts_as_laundry) VALUES ($1, $2, $3, $4) RETURNING *', [name, price, category || 'Other', counts_as_laundry === true]);
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/extras/:id', authenticate, requirePerm('extras'), async (req, res) => {
  const { name, price, category, counts_as_laundry } = req.body;
  try {
    const result = await pool.query('UPDATE extras SET name=$1, price=$2, category=$3, counts_as_laundry=$4 WHERE id=$5 RETURNING *', [name, price, category, counts_as_laundry === true, req.params.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Extra not found' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/extras/:id', authenticate, requirePerm('extras'), async (req, res) => {
  try {
    await pool.query('DELETE FROM extras WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Settings routes
app.get('/api/settings', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM settings');
    const settings = {};
    const stringKeys = ['companyName', 'companyAddress', 'storePhone', 'managerPhone'];
    result.rows.forEach(row => { 
      settings[row.key] = stringKeys.includes(row.key) ? row.value : parseFloat(row.value); 
    });
    if (!settings.companyName) settings.companyName = 'WEBSTER AVE LAUNDROMAT';
    if (!settings.companyAddress) settings.companyAddress = '1363 WEBSTER AVE, NEW YORK, NY 10456';
    if (!settings.storePhone) settings.storePhone = '929-263-1560';
    if (!settings.managerPhone) settings.managerPhone = '347-632-2024';
    if (!settings.photoRetentionDays) settings.photoRetentionDays = 45;
    res.json(settings);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/settings', authenticate, adminOnly, async (req, res) => {
  const { sameDayMult, defaultRate, companyName, companyAddress, storePhone, managerPhone, photoRetentionDays } = req.body;
  try {
    if (sameDayMult !== undefined) await pool.query('INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2', ['sameDayMult', sameDayMult.toString()]);
    if (defaultRate !== undefined) await pool.query('INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2', ['defaultRate', defaultRate.toString()]);
    if (companyName !== undefined) await pool.query('INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2', ['companyName', companyName]);
    if (companyAddress !== undefined) await pool.query('INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2', ['companyAddress', companyAddress]);
    if (storePhone !== undefined) await pool.query('INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2', ['storePhone', storePhone]);
    if (managerPhone !== undefined) await pool.query('INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2', ['managerPhone', managerPhone]);
    if (photoRetentionDays !== undefined) await pool.query('INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2', ['photoRetentionDays', photoRetentionDays.toString()]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Reports routes
app.get('/api/reports/invoice', authenticate, requirePerm('invoices'), async (req, res) => {
  const { cleaner_id, start_date, end_date } = req.query;
  if (!cleaner_id || !start_date || !end_date) return res.status(400).json({ error: 'cleaner_id, start_date, and end_date required' });

  try {
    const cleanerResult = await pool.query('SELECT * FROM cleaners WHERE id = $1', [cleaner_id]);
    const cleaner = cleanerResult.rows[0];
    
    // If end_date is a Saturday, include following Sunday's orders in this week's invoice
    // (Sunday orders are data entry mistakes and belong to the prior Mon-Sat week)
    const endDate = new Date(end_date + 'T12:00:00');
    const endDay = endDate.getDay(); // 0=Sun,6=Sat
    let adjustedEnd = end_date;
    if (endDay === 6) { // Saturday - include Sunday
      const sun = new Date(endDate);
      sun.setDate(sun.getDate() + 1);
      adjustedEnd = sun.toISOString().split('T')[0];
    }

    const ordersResult = await pool.query(
      `SELECT o.id, o.order_num, o.cleaner_id, o.weight, o.service_type, o.pickup_date, o.bag_color, o.extras, o.notes, o.staff_name, o.price_adjustment, o.customer_address, o.customer_apt, c.name as cleaner_name, c.rate as cleaner_rate, c.min_weight, c.congestion_zone, c.congestion_rate
       FROM orders o JOIN cleaners c ON o.cleaner_id = c.id 
       WHERE o.cleaner_id = $1 AND o.pickup_date >= $2 AND o.pickup_date <= $3 AND (o.deleted_at IS NULL) ORDER BY o.pickup_date, o.order_num`,
      [cleaner_id, start_date, adjustedEnd]
    );

    const extrasResult = await pool.query('SELECT * FROM extras');
    const extrasMap = {};
    extrasResult.rows.forEach(e => { extrasMap[e.id] = e; });

    const cleanerExtrasResult = await pool.query('SELECT * FROM cleaner_extras WHERE cleaner_id = $1', [cleaner_id]);
    const cleanerExtrasMap = {};
    cleanerExtrasResult.rows.forEach(ce => { cleanerExtrasMap[ce.extra_id] = parseFloat(ce.custom_price); });

    const settingsResult = await pool.query('SELECT * FROM settings');
    const settings = {};
    settingsResult.rows.forEach(row => { var v = parseFloat(row.value); if (!isNaN(v)) settings[row.key] = v; });

    const uniquePickupDates = new Set();

    const orderNums = ordersResult.rows.map(o => parseInt(o.order_num.replace(/\D/g, ''))).filter(n => !isNaN(n)).sort((a, b) => a - b);
    const sequenceWarnings = [];
    
    // Cluster order numbers into sequences where consecutive members differ by ≤ 10
    // Then flag isolated numbers (likely typos) — a number with no neighbor within 10
    if (orderNums.length > 1) {
      const clusters = [];
      let currentCluster = [orderNums[0]];
      for (let i = 1; i < orderNums.length; i++) {
        if (orderNums[i] - orderNums[i - 1] <= 50) {
          currentCluster.push(orderNums[i]);
        } else {
          clusters.push(currentCluster);
          currentCluster = [orderNums[i]];
        }
      }
      clusters.push(currentCluster);
      
      // Flag single-number clusters (isolated numbers far from any sequence)
      for (const cluster of clusters) {
        if (cluster.length === 1) {
          const num = cluster[0];
          // Find the nearest number in any other cluster
          let nearestDist = Infinity;
          let nearestNum = null;
          for (const other of orderNums) {
            if (other !== num) {
              const dist = Math.abs(other - num);
              if (dist < nearestDist) { nearestDist = dist; nearestNum = other; }
            }
          }
          if (nearestDist > 50 && nearestNum !== null) {
            sequenceWarnings.push({ from: nearestNum, to: num, gap: num - nearestNum });
          }
        }
        // Also flag internal gaps within a cluster > 5 (possible missed orders)
        if (cluster.length > 1) {
          for (let i = 1; i < cluster.length; i++) {
            const gap = cluster[i] - cluster[i - 1];
            if (gap > 25 && gap <= 50) {
              // Small gap within cluster — possible missed orders, soft warning
              sequenceWarnings.push({ from: cluster[i - 1], to: cluster[i], gap });
            }
          }
        }
      }
    }

    const orders = ordersResult.rows.map(o => {
      const minWeight = parseFloat(o.min_weight) || 10;
      // Most extras are a flat charge: brought in on their own, the order is that charge
        // and nothing else. An item flagged "counts as laundry" on the Extras tab (a small
        // rug) is washed like ordinary clothes, so an order holding only those owes the
        // cleaner's weight minimum. Inside a weighed order either kind adds only its price.
        const laundryLike = (o.extras || []).some(id => extrasMap[id] && extrasMap[id].counts_as_laundry);
        const billedWeight = Math.max(parseFloat(o.weight) || 0,
          (parseFloat(o.weight) > 0 || laundryLike) ? minWeight : 0);
      const rate = parseFloat(o.cleaner_rate);
      const mult = o.service_type === 'same-day' ? (settings.sameDayMult || 1) : 1;
      const base = billedWeight * rate * mult;

      const extrasTotal = (o.extras || []).reduce((sum, id) => {
        const customPrice = cleanerExtrasMap[id];
        const defaultPrice = extrasMap[id]?.price || 0;
        return sum + (customPrice !== undefined ? customPrice : parseFloat(defaultPrice));
      }, 0);

      const extrasFormatted = (o.extras || []).map(id => {
        const ex = extrasMap[id];
        const customPrice = cleanerExtrasMap[id];
        const price = customPrice !== undefined ? customPrice : parseFloat(ex?.price || 0);
        return ex ? ex.name : null;
      }).filter(Boolean).join(', ');

      if (o.pickup_date) {
        uniquePickupDates.add(o.pickup_date.toISOString().split('T')[0]);
      }

      return { ...o, total: base + extrasTotal + parseFloat(o.price_adjustment || 0), extras_formatted: extrasFormatted, billed_weight: billedWeight };
    });

    const ordersTotal = orders.reduce((sum, o) => sum + o.total, 0);

    let congestionSurcharge = 0;
    let congestionDays = 0;
    if (cleaner && cleaner.congestion_zone) {
      congestionDays = uniquePickupDates.size;
      congestionSurcharge = congestionDays * parseFloat(cleaner.congestion_rate || 5);
    }

    // DELIVERY: one fee per STOP - a stop being a distinct pickup day in this period.
    // Same basis as congestion. This block is duplicated at every place that totals an
    // invoice; if you change it here, change it in all of them or the printed invoice
    // and the Payments balance will disagree.
    let deliveryCharge = 0;
    let deliveryStops = 0;
    if (cleaner && cleaner.delivery_charge) {
      deliveryStops = uniquePickupDates.size;
      deliveryCharge = deliveryStops * parseFloat(cleaner.delivery_rate || 0);
    }

    let grandTotal = ordersTotal + congestionSurcharge + deliveryCharge;

    // The permanent invoice number, if this period has been generated in Payments.
    // Looked up, never calculated - so Payments, the Invoices tab and the PDF all
    // print the same number for the same invoice, in any year.
    let invoiceNo = null;
    try {
      const inv = await pool.query(
        `SELECT invoice_no FROM invoice_tracking
         WHERE cleaner_id = $1 AND week_start = $2 AND invoice_no IS NOT NULL LIMIT 1`,
        [cleaner_id, start_date]);
      if (inv.rows.length) invoiceNo = inv.rows[0].invoice_no;
    } catch (e) { /* numbering is informational - never fail the invoice over it */ }

    // A flat-rate customer's invoice is the contract price and a line saying what it
    // covers - not a list of pickups. The weight still gets reported so Troy can see
    // whether they are inside the allowance he agreed to.
    const flatMonthlyRate = parseFloat(cleaner?.flat_monthly_rate || 0);
    const isFlatRate = flatMonthlyRate > 0;
    if (isFlatRate) grandTotal = flatMonthlyRate;

    res.json({
      orders,
      ordersTotal,
      isFlatRate,
      flatMonthlyRate,
      flatRateServices: cleaner?.flat_rate_services || '',
      flatRateWeight: orders.reduce((t, o) => t + parseFloat(o.weight || 0), 0),
      congestionZone: cleaner?.congestion_zone || false,
      congestionRate: parseFloat(cleaner?.congestion_rate || 5),
      congestionDays,
      congestionSurcharge,
      deliveryEnabled: cleaner?.delivery_charge || false,
      deliveryRate: parseFloat(cleaner?.delivery_rate || 0),
      deliveryStops,
      deliveryCharge,
      grandTotal,
      invoice_no: invoiceNo,
      sequenceWarnings
    });
  } catch (err) {
    console.error('Invoice report error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/reports/invoices-all', authenticate, requirePerm('invoices'), async (req, res) => {
  const { start_date, end_date } = req.query;
  if (!start_date || !end_date) return res.status(400).json({ error: 'start_date and end_date required' });

  try {
    const cleanersResult = await pool.query('SELECT * FROM cleaners ORDER BY name');
    const extrasResult = await pool.query('SELECT * FROM extras');
    const extrasMap = {};
    extrasResult.rows.forEach(e => { extrasMap[e.id] = e; });

    const cleanerExtrasResult = await pool.query('SELECT * FROM cleaner_extras');
    const cleanerExtrasMap = {};
    cleanerExtrasResult.rows.forEach(ce => {
      if (!cleanerExtrasMap[ce.cleaner_id]) cleanerExtrasMap[ce.cleaner_id] = {};
      cleanerExtrasMap[ce.cleaner_id][ce.extra_id] = parseFloat(ce.custom_price);
    });

    const settingsResult = await pool.query('SELECT * FROM settings');
    const settings = {};
    settingsResult.rows.forEach(row => { var v = parseFloat(row.value); if (!isNaN(v)) settings[row.key] = v; });

    const invoices = [];

    // If end_date is Saturday, include following Sunday (Sunday orders belong to prior week)
    const endDate2 = new Date(end_date + 'T12:00:00');
    const endDay2 = endDate2.getDay();
    let adjustedEnd2 = end_date;
    if (endDay2 === 6) {
      const sun = new Date(endDate2);
      sun.setDate(sun.getDate() + 1);
      adjustedEnd2 = sun.toISOString().split('T')[0];
    }

    for (const cleaner of cleanersResult.rows) {
      const ordersResult = await pool.query(
        `SELECT id, order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt, created_at FROM orders WHERE cleaner_id = $1 AND pickup_date >= $2 AND pickup_date <= $3 AND deleted_at IS NULL ORDER BY pickup_date, order_num`,
        [cleaner.id, start_date, adjustedEnd2]
      );

      if (ordersResult.rows.length === 0) continue;

      const cleanerPrices = cleanerExtrasMap[cleaner.id] || {};
      const uniquePickupDates = new Set();

      const orders = ordersResult.rows.map(o => {
        const minWeight = parseFloat(cleaner.min_weight) || 10;
        // Most extras are a flat charge: brought in on their own, the order is that charge
        // and nothing else. An item flagged "counts as laundry" on the Extras tab (a small
        // rug) is washed like ordinary clothes, so an order holding only those owes the
        // cleaner's weight minimum. Inside a weighed order either kind adds only its price.
        const laundryLike = (o.extras || []).some(id => extrasMap[id] && extrasMap[id].counts_as_laundry);
        const billedWeight = Math.max(parseFloat(o.weight) || 0,
          (parseFloat(o.weight) > 0 || laundryLike) ? minWeight : 0);
        const rate = parseFloat(cleaner.rate);
        const mult = o.service_type === 'same-day' ? (settings.sameDayMult || 1) : 1;
        const base = billedWeight * rate * mult;

        const extrasTotal = (o.extras || []).reduce((sum, id) => {
          const customPrice = cleanerPrices[id];
          const defaultPrice = extrasMap[id]?.price || 0;
          return sum + (customPrice !== undefined ? customPrice : parseFloat(defaultPrice));
        }, 0);

        const extrasFormatted = (o.extras || []).map(id => {
          const ex = extrasMap[id];
          const customPrice = cleanerPrices[id];
          const price = customPrice !== undefined ? customPrice : parseFloat(ex?.price || 0);
          return ex ? ex.name : null;
        }).filter(Boolean).join(', ');

        if (o.pickup_date) {
          uniquePickupDates.add(o.pickup_date.toISOString().split('T')[0]);
        }

        return { ...o, total: base + extrasTotal + parseFloat(o.price_adjustment || 0), extras_formatted: extrasFormatted };
      });

      const ordersTotal = orders.reduce((sum, o) => sum + o.total, 0);

      let congestionSurcharge = 0;
      let congestionDays = 0;
      if (cleaner.congestion_zone) {
        congestionDays = uniquePickupDates.size;
        congestionSurcharge = congestionDays * parseFloat(cleaner.congestion_rate || 5);
      }

      // Same delivery rule as the single-invoice endpoint above.
      let deliveryCharge = 0;
      let deliveryStops = 0;
      if (cleaner.delivery_charge) {
        deliveryStops = uniquePickupDates.size;
        deliveryCharge = deliveryStops * parseFloat(cleaner.delivery_rate || 0);
      }

      const flatMonthlyRate = parseFloat(cleaner.flat_monthly_rate || 0);
      const isFlatRate = flatMonthlyRate > 0;
      const grandTotal = isFlatRate ? flatMonthlyRate
                                    : (ordersTotal + congestionSurcharge + deliveryCharge);

      invoices.push({
        isFlatRate, flatMonthlyRate,
        flatRateServices: cleaner.flat_rate_services || '',
        flatRateWeight: orders.reduce((t2, o) => t2 + parseFloat(o.weight || 0), 0),
        cleaner,
        orders,
        ordersTotal,
        congestionZone: cleaner.congestion_zone,
        congestionRate: parseFloat(cleaner.congestion_rate || 5),
        congestionDays,
        congestionSurcharge,
        deliveryEnabled: cleaner.delivery_charge || false,
        deliveryRate: parseFloat(cleaner.delivery_rate || 0),
        deliveryStops,
        deliveryCharge,
        grandTotal
      });
    }

    // Attach each invoice's permanent number. The batch export used to number pages
    // 1,2,3 by position in the batch, so the same invoice printed here and printed
    // on its own carried two different numbers - and a cleaner with no orders that
    // week shifted everyone after them.
    try {
      const nos = await pool.query(
        `SELECT cleaner_id, invoice_no FROM invoice_tracking
         WHERE week_start = $1 AND invoice_no IS NOT NULL`, [start_date]);
      const byCleaner = {};
      nos.rows.forEach(r => { byCleaner[r.cleaner_id] = r.invoice_no; });
      invoices.forEach(iv => { iv.invoice_no = byCleaner[iv.cleaner.id] || null; });
    } catch (e) { /* numbering is informational - never fail the export over it */ }

    res.json({ invoices });
  } catch (err) {
    console.error('All invoices error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/reports/daily', authenticate, requirePerm('reports'), async (req, res) => {
  const { start_date, end_date } = req.query;
  try {
    const result = await pool.query(`
      SELECT pickup_date, c.route, COUNT(*) as order_count, SUM(o.weight) as total_weight
      FROM orders o JOIN cleaners c ON o.cleaner_id = c.id
      WHERE o.pickup_date >= $1 AND o.pickup_date <= $2
      GROUP BY o.pickup_date, c.route ORDER BY o.pickup_date
    `, [start_date, end_date]);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Invoice revenue summary from invoice_tracking
app.get('/api/reports/invoice-revenue', authenticate, requirePerm('reports'), async (req, res) => {
  const { start_date, end_date } = req.query;
  try {
    // DOUBLE-COUNT GUARD: a cleaner contributes exactly ONE row type - the one that
    // matches its own billing_cycle. Weekly cleaners contribute their weekly rows;
    // true monthly cleaners (Lincoln Plaza, Harlem) contribute their calendar-month
    // rows. Without this, a cleaner holding both is counted twice; filtering to
    // weekly-only instead would drop the true monthly cleaners out of revenue entirely.
    const CYCLE_MATCH = "AND COALESCE(it.billing_cycle,'weekly') = COALESCE(c.billing_cycle,'weekly')";

    const totals = await pool.query(`
      SELECT COUNT(*) as invoice_count, COALESCE(SUM(it.invoice_amount),0) as total_invoiced,
        COALESCE(SUM(it.amount_paid),0) as total_paid, COALESCE(SUM(it.invoice_amount - it.amount_paid),0) as total_due
      FROM invoice_tracking it JOIN cleaners c ON it.cleaner_id = c.id
      WHERE it.week_start >= $1 AND it.week_end <= $2 ${CYCLE_MATCH}`, [start_date, end_date]);

    const byCleaner = await pool.query(`
      SELECT c.name, c.route, COUNT(*) as invoices, COALESCE(SUM(it.invoice_amount),0) as invoiced,
        COALESCE(SUM(it.amount_paid),0) as paid, COALESCE(SUM(it.invoice_amount - it.amount_paid),0) as due
      FROM invoice_tracking it JOIN cleaners c ON it.cleaner_id = c.id
      WHERE it.week_start >= $1 AND it.week_end <= $2 ${CYCLE_MATCH}
      GROUP BY c.id, c.name, c.route ORDER BY invoiced DESC`, [start_date, end_date]);

    const byMonth = await pool.query(`
      SELECT TO_CHAR(it.week_start, 'YYYY-MM') as month, COUNT(*) as invoices,
        COALESCE(SUM(it.invoice_amount),0) as invoiced, COALESCE(SUM(it.amount_paid),0) as paid
      FROM invoice_tracking it JOIN cleaners c ON it.cleaner_id = c.id
      WHERE it.week_start >= $1 AND it.week_end <= $2 ${CYCLE_MATCH}
      GROUP BY TO_CHAR(it.week_start, 'YYYY-MM') ORDER BY month`, [start_date, end_date]);

    res.json({ totals: totals.rows[0], byCleaner: byCleaner.rows, byMonth: byMonth.rows });
  } catch (err) { console.error('Invoice revenue error:', err); res.status(500).json({ error: err.message }); }
});

// Trends data - aggregated by day, week, month
app.get('/api/reports/trends', authenticate, requirePerm('reports'), async (req, res) => {
  const { start_date, end_date, day_of_week } = req.query;
  try {
    let conditions = [];
    const params = [];
    // Only filter deleted if column exists
    try { await pool.query("SELECT deleted_at FROM orders LIMIT 1"); conditions.push('o.deleted_at IS NULL'); } catch(e) {}
    if (start_date) { params.push(start_date); conditions.push(`o.pickup_date >= $${params.length}`); }
    if (end_date) { params.push(end_date); conditions.push(`o.pickup_date <= $${params.length}`); }
    if (day_of_week !== undefined && day_of_week !== '') { params.push(parseInt(day_of_week)); conditions.push(`EXTRACT(DOW FROM o.pickup_date) = $${params.length}`); }
    const where = conditions.length > 0 ? ' WHERE ' + conditions.join(' AND ') : '';

    // Daily data
    const daily = await pool.query(`
      SELECT o.pickup_date::date as date, COUNT(*) as orders, COALESCE(SUM(o.weight),0) as weight,
        EXTRACT(DOW FROM o.pickup_date) as dow
      FROM orders o${where}
      GROUP BY o.pickup_date::date, EXTRACT(DOW FROM o.pickup_date)
      ORDER BY o.pickup_date::date
    `, params);

    // Calculate amounts properly with cleaner rates
    const dailyWithAmount = await pool.query(`
      SELECT o.pickup_date::date as date, COUNT(*) as orders, COALESCE(SUM(o.weight),0) as weight,
        EXTRACT(DOW FROM o.pickup_date) as dow
      FROM orders o${where}
      GROUP BY o.pickup_date::date, EXTRACT(DOW FROM o.pickup_date)
      ORDER BY o.pickup_date::date
    `, params);

    // Weekly aggregation
    const weekly = await pool.query(`
      SELECT DATE_TRUNC('week', o.pickup_date)::date as week_start,
        COUNT(*) as orders, COALESCE(SUM(o.weight),0) as weight
      FROM orders o${where}
      GROUP BY DATE_TRUNC('week', o.pickup_date)
      ORDER BY week_start
    `, params);

    // Monthly aggregation
    const monthly = await pool.query(`
      SELECT TO_CHAR(o.pickup_date, 'YYYY-MM') as month,
        COUNT(*) as orders, COALESCE(SUM(o.weight),0) as weight
      FROM orders o${where}
      GROUP BY TO_CHAR(o.pickup_date, 'YYYY-MM')
      ORDER BY month
    `, params);

    // Day-of-week averages
    const dowAvg = await pool.query(`
      SELECT EXTRACT(DOW FROM o.pickup_date) as dow,
        COUNT(*) as total_orders,
        COUNT(DISTINCT o.pickup_date::date) as day_count,
        ROUND(COUNT(*)::numeric / GREATEST(COUNT(DISTINCT o.pickup_date::date),1), 1) as avg_orders,
        ROUND(SUM(o.weight)::numeric / GREATEST(COUNT(DISTINCT o.pickup_date::date),1), 1) as avg_weight
      FROM orders o${where}
      GROUP BY EXTRACT(DOW FROM o.pickup_date)
      ORDER BY EXTRACT(DOW FROM o.pickup_date)
    `, params);

    res.json({
      daily: daily.rows,
      weekly: weekly.rows,
      monthly: monthly.rows,
      dowAvg: dowAvg.rows
    });
  } catch (err) { console.error('Trends error:', err); res.status(500).json({ error: err.message }); }
});

app.get('/api/reports/daily-stats', authenticate, requirePerm('reports'), async (req, res) => {
  const { start_date, end_date } = req.query;
  try {
    const cleaners = await pool.query('SELECT * FROM cleaners');
    const cleanerMap = {};
    cleaners.rows.forEach(c => { cleanerMap[c.id] = c; });

    const extrasResult = await pool.query('SELECT * FROM extras');
    const extrasMap = {};
    extrasResult.rows.forEach(e => { extrasMap[e.id] = e; });

    const cleanerExtrasResult = await pool.query('SELECT * FROM cleaner_extras');
    const cleanerExtrasMap = {};
    cleanerExtrasResult.rows.forEach(ce => {
      if (!cleanerExtrasMap[ce.cleaner_id]) cleanerExtrasMap[ce.cleaner_id] = {};
      cleanerExtrasMap[ce.cleaner_id][ce.extra_id] = parseFloat(ce.custom_price);
    });

    const settingsResult = await pool.query('SELECT * FROM settings');
    const settings = {};
    settingsResult.rows.forEach(row => { var v = parseFloat(row.value); if (!isNaN(v)) settings[row.key] = v; });

    const ordersResult = await pool.query(
      'SELECT id, order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt, created_at FROM orders WHERE deleted_at IS NULL AND pickup_date >= $1 AND pickup_date <= $2',
      [start_date, end_date]
    );
    console.log('daily-stats query:', start_date, 'to', end_date, '- found', ordersResult.rows.length, 'orders');

    let totalOrders = 0, totalWeight = 0, totalAmount = 0;
    let eastOrders = 0, eastAmount = 0, westOrders = 0, westAmount = 0;
    let sameDayOrders = 0, sameDayWeight = 0, twentyFourOrders = 0, twentyFourWeight = 0;
    let sameDayEast = 0, sameDayEastWeight = 0, sameDayWest = 0, sameDayWestWeight = 0;
    let nextDayEast = 0, nextDayEastWeight = 0, nextDayWest = 0, nextDayWestWeight = 0;
    const cleanerStats = {};
    const dailyStats = {};
    const cleanerPickupDates = {};
    const staffShifts = {}; // staffShifts[staffName][dateKey] = {am: 0, pm: 0}

    for (const o of ordersResult.rows) {
      const cleaner = cleanerMap[o.cleaner_id];
      if (!cleaner) continue;

      const cleanerPrices = cleanerExtrasMap[o.cleaner_id] || {};
      const minWeight = parseFloat(cleaner.min_weight) || 10;
      // Most extras are a flat charge: brought in on their own, the order is that charge
        // and nothing else. An item flagged "counts as laundry" on the Extras tab (a small
        // rug) is washed like ordinary clothes, so an order holding only those owes the
        // cleaner's weight minimum. Inside a weighed order either kind adds only its price.
        const laundryLike = (o.extras || []).some(id => extrasMap[id] && extrasMap[id].counts_as_laundry);
        const billedWeight = Math.max(parseFloat(o.weight) || 0,
          (parseFloat(o.weight) > 0 || laundryLike) ? minWeight : 0);
      const mult = o.service_type === 'same-day' ? (settings.sameDayMult || 1) : 1;
      const base = billedWeight * parseFloat(cleaner.rate) * mult;
      const extrasTotal = (o.extras || []).reduce((sum, id) => {
        const customPrice = cleanerPrices[id];
        return sum + (customPrice !== undefined ? customPrice : parseFloat(extrasMap[id]?.price || 0));
      }, 0);
      const orderTotal = base + extrasTotal + parseFloat(o.price_adjustment || 0);

      totalOrders++;
      totalWeight += parseFloat(o.weight);
      totalAmount += orderTotal;

      if (cleaner.route === 'east') { eastOrders++; eastAmount += orderTotal; }
      else { westOrders++; westAmount += orderTotal; }

      if (o.service_type === 'same-day') { sameDayOrders++; sameDayWeight += parseFloat(o.weight); if(cleaner.route==='east'){sameDayEast++;sameDayEastWeight+=parseFloat(o.weight)}else{sameDayWest++;sameDayWestWeight+=parseFloat(o.weight)} }
      else { twentyFourOrders++; twentyFourWeight += parseFloat(o.weight); if(cleaner.route==='east'){nextDayEast++;nextDayEastWeight+=parseFloat(o.weight)}else{nextDayWest++;nextDayWestWeight+=parseFloat(o.weight)} }

      if (!cleanerStats[cleaner.id]) cleanerStats[cleaner.id] = { name: cleaner.name, route: cleaner.route, orders: 0, weight: 0, amount: 0, congestion_zone: cleaner.congestion_zone, congestion_rate: parseFloat(cleaner.congestion_rate || 5) };
      cleanerStats[cleaner.id].orders++;
      cleanerStats[cleaner.id].weight += parseFloat(o.weight);
      cleanerStats[cleaner.id].amount += orderTotal;

      // Track distinct pickup days for ANY cleaner carrying a per-stop charge. This
      // tested congestion_zone alone, so a cleaner with only a delivery charge was
      // never counted and their delivery revenue read as zero in reports.
      if ((cleaner.congestion_zone || cleaner.delivery_charge) && o.pickup_date) {
        if (!cleanerPickupDates[cleaner.id]) cleanerPickupDates[cleaner.id] = new Set();
        cleanerPickupDates[cleaner.id].add(o.pickup_date.toISOString().split('T')[0]);
      }

      const dateKey = o.pickup_date.toISOString().split('T')[0];
      if (!dailyStats[dateKey]) dailyStats[dateKey] = { date: dateKey, orders: 0, weight: 0, amount: 0, eastOrders: 0, eastAmount: 0, westOrders: 0, westAmount: 0 };
      dailyStats[dateKey].orders++;
      dailyStats[dateKey].weight += parseFloat(o.weight);
      dailyStats[dateKey].amount += orderTotal;
      if (cleaner.route === 'east') { dailyStats[dateKey].eastOrders++; dailyStats[dateKey].eastAmount += orderTotal; }
      else { dailyStats[dateKey].westOrders++; dailyStats[dateKey].westAmount += orderTotal; }

      // Staff shift tracking
      if (o.staff_name) {
        const staffName = o.staff_name.trim().charAt(0).toUpperCase() + o.staff_name.trim().slice(1).toLowerCase();
        if (staffName) {
          if (!staffShifts[staffName]) staffShifts[staffName] = {};
          if (!staffShifts[staffName][dateKey]) staffShifts[staffName][dateKey] = { am: 0, pm: 0 };
          const createdHour = o.created_at ? new Date(o.created_at).getHours() : 12;
          if (createdHour < 12) { staffShifts[staffName][dateKey].am++; }
          else { staffShifts[staffName][dateKey].pm++; }
        }
      }
    }

    let totalCongestion = 0;
    let totalDelivery = 0;
    for (const cleanerId in cleanerPickupDates) {
      const cleaner = cleanerMap[cleanerId];
      const days = cleanerPickupDates[cleanerId].size;
      const charge = cleaner.congestion_zone ? days * parseFloat(cleaner.congestion_rate || 5) : 0;
      totalCongestion += charge;
      // Delivery revenue, reported separately so its contribution is visible.
      const delCharge = cleaner.delivery_charge ? days * parseFloat(cleaner.delivery_rate || 0) : 0;
      totalDelivery += delCharge;
      if (cleanerStats[cleanerId]) {
        cleanerStats[cleanerId].congestion_days = days;
        cleanerStats[cleanerId].congestion_charge = charge;
        cleanerStats[cleanerId].delivery_stops = cleaner.delivery_charge ? days : 0;
        cleanerStats[cleanerId].delivery_charge = delCharge;
      }
    }

    res.json({
      totals: {
        total_orders: totalOrders, total_weight: totalWeight, total_amount: totalAmount,
        total_congestion: totalCongestion, grand_total: totalAmount + totalCongestion,
        east_orders: eastOrders, east_amount: eastAmount, west_orders: westOrders, west_amount: westAmount,
        same_day_orders: sameDayOrders, same_day_weight: sameDayWeight,
        same_day_east: sameDayEast, same_day_east_weight: sameDayEastWeight,
        same_day_west: sameDayWest, same_day_west_weight: sameDayWestWeight,
        twenty_four_hour_orders: twentyFourOrders, twenty_four_hour_weight: twentyFourWeight,
        next_day_east: nextDayEast, next_day_east_weight: nextDayEastWeight,
        next_day_west: nextDayWest, next_day_west_weight: nextDayWestWeight,
        raw_query_count: ordersResult.rows.length
      },
      cleanerBreakdown: Object.values(cleanerStats).sort((a, b) => b.amount - a.amount),
      dailyBreakdown: Object.values(dailyStats).sort((a, b) => a.date.localeCompare(b.date)),
      staffShifts: (() => {
        // Collect all dates across all staff
        const allDates = new Set();
        Object.values(staffShifts).forEach(days => Object.keys(days).forEach(d => allDates.add(d)));
        const sortedDates = Array.from(allDates).sort();
        return Object.entries(staffShifts).map(([name, days]) => ({
          name,
          days: sortedDates.map(date => ({ date, am: (days[date] || {}).am || 0, pm: (days[date] || {}).pm || 0, total: ((days[date] || {}).am || 0) + ((days[date] || {}).pm || 0) })),
          totalAm: Object.values(days).reduce((s, d) => s + d.am, 0),
          totalPm: Object.values(days).reduce((s, d) => s + d.pm, 0),
          totalOrders: Object.values(days).reduce((s, d) => s + d.am + d.pm, 0)
        })).sort((a, b) => b.totalOrders - a.totalOrders);
      })()
    });
  } catch (err) {
    console.error('Daily stats error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Invoice tracking routes
app.get('/api/invoice-tracking', authenticate, requirePerm('invoices'), async (req, res) => {
  try {
    const { billing_cycle } = req.query;
    let query = `SELECT it.*, c.name as cleaner_name, c.route, COALESCE(it.billing_cycle, 'weekly') as billing_cycle
      FROM invoice_tracking it JOIN cleaners c ON it.cleaner_id = c.id`;
    const params = [];
    if (billing_cycle) { params.push(billing_cycle); query += ` WHERE COALESCE(it.billing_cycle, 'weekly') = $1`; }
    query += ' ORDER BY it.week_start DESC, c.name';
    const result = await pool.query(query, params);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/invoice-tracking/summary', authenticate, requirePerm('invoices'), async (req, res) => {
  try {
    // Same double-count guard as /reports/invoice-revenue: each cleaner contributes only
    // the row type matching its own billing_cycle. These are all-time per-cleaner totals,
    // so the figure is identical on the Weekly and Monthly tabs - the billing_cycle query
    // param is accepted and ignored for backward compatibility.
    const bcFilter = " WHERE COALESCE(it.billing_cycle,'weekly') = COALESCE(c.billing_cycle,'weekly')";
    const params = [];
    const result = await pool.query(`
      SELECT c.name as cleaner_name, c.route,
        SUM(it.invoice_amount) as total_invoiced,
        SUM(it.amount_paid) as total_paid,
        SUM(it.invoice_amount - it.amount_paid) as total_due
      FROM invoice_tracking it JOIN cleaners c ON it.cleaner_id = c.id${bcFilter}
      GROUP BY c.id, c.name, c.route ORDER BY c.name
    `, params);
    const overall = await pool.query(`
      SELECT SUM(it.invoice_amount) as total_invoiced, SUM(it.amount_paid) as total_paid,
        SUM(it.invoice_amount - it.amount_paid) as total_due
      FROM invoice_tracking it JOIN cleaners c ON it.cleaner_id = c.id${bcFilter}
    `, params);
    res.json({ cleaners: result.rows, overall: overall.rows[0] });
  } catch (err) {
    console.error('Invoice summary error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/invoice-tracking/generate-week', authenticate, requirePerm('invoices'), async (req, res) => {
  const { week_start, week_end, billing_cycle, cleaner_id } = req.body;
  try {
    let cleanerQuery = 'SELECT * FROM cleaners WHERE 1=1';
    const cleanerParams = [];
    if (billing_cycle) {
      cleanerParams.push(billing_cycle);
      cleanerQuery += " AND COALESCE(billing_cycle, 'weekly') = $" + cleanerParams.length;
    }
    if (cleaner_id) {
      cleanerParams.push(cleaner_id);
      cleanerQuery += " AND id = $" + cleanerParams.length;
    }
    const cleaners = await pool.query(cleanerQuery, cleanerParams);
    const extrasResult = await pool.query('SELECT * FROM extras');
    const extrasMap = {};
    extrasResult.rows.forEach(e => { extrasMap[e.id] = e; });

    const cleanerExtrasResult = await pool.query('SELECT * FROM cleaner_extras');
    const cleanerExtrasMap = {};
    cleanerExtrasResult.rows.forEach(ce => {
      if (!cleanerExtrasMap[ce.cleaner_id]) cleanerExtrasMap[ce.cleaner_id] = {};
      cleanerExtrasMap[ce.cleaner_id][ce.extra_id] = parseFloat(ce.custom_price);
    });

    const settingsResult = await pool.query('SELECT * FROM settings');
    const settings = {};
    settingsResult.rows.forEach(row => { var v = parseFloat(row.value); if (!isNaN(v)) settings[row.key] = v; });

    // Remove existing UNPAID records for targeted cleaners on this start date.
    // Not filtered by cycle: the unique key is (cleaner_id, week_start), so a stale
    // record of the other cycle would block the insert and silently update instead.
    let cleanerIds = cleaners.rows.map(c => c.id);
    let blockedPaid = [];
    // Capture any invoice number already issued for these cleaner/week pairs BEFORE
    // the delete below. Regenerating a week must never change the number on an invoice
    // the cleaner may already be holding - the number is the whole point of storing it.
    const keptNumbers = {};
    if (cleanerIds.length > 0) {
      const existing = await pool.query(
        `SELECT cleaner_id, invoice_no, invoice_no_at FROM invoice_tracking
         WHERE cleaner_id = ANY($1::int[]) AND week_start = $2 AND invoice_no IS NOT NULL`,
        [cleanerIds, week_start]);
      existing.rows.forEach(r => { keptNumbers[r.cleaner_id] = { no: r.invoice_no, at: r.invoice_no_at }; });

      await pool.query(
        `DELETE FROM invoice_tracking WHERE cleaner_id = ANY($1::int[])
         AND week_start = $2 AND status != 'paid'`,
        [cleanerIds, week_start]
      );
      // Anything still sitting on this start date is PAID - we won't touch it, but we must report it
      const stillThere = await pool.query(
        `SELECT c.name, COALESCE(it.billing_cycle,'weekly') AS cyc FROM invoice_tracking it
         JOIN cleaners c ON c.id = it.cleaner_id
         WHERE it.cleaner_id = ANY($1::int[]) AND it.week_start = $2`,
        [cleanerIds, week_start]
      );
      blockedPaid = stillThere.rows
        .filter(r => r.cyc !== (billing_cycle || 'weekly'))
        .map(r => r.name);
    }

    let generated = 0;
    let noOrders = [];
    for (const cleaner of cleaners.rows) {
      // If end_date is Saturday, include following Sunday (Sunday orders belong to prior week)
      let genEnd = week_end;
      const genEndDate = new Date(week_end + 'T12:00:00');
      if (genEndDate.getDay() === 6) {
        const sun = new Date(genEndDate); sun.setDate(sun.getDate() + 1);
        genEnd = sun.toISOString().split('T')[0];
      }
      const orders = await pool.query(
        'SELECT id, order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt, created_at FROM orders WHERE cleaner_id = $1 AND pickup_date >= $2 AND pickup_date <= $3 AND deleted_at IS NULL',
        [cleaner.id, week_start, genEnd]
      );
      // A flat-rate customer owes the agreed amount whether or not a single bag moved
      // that period, so an empty order list must not skip them the way it skips
      // everybody else.
      const flatRate = parseFloat(cleaner.flat_monthly_rate || 0);
      if (!(flatRate > 0) && orders.rows.length === 0) { noOrders.push(cleaner.name); continue; }

      const cleanerPrices = cleanerExtrasMap[cleaner.id] || {};
      const uniquePickupDates = new Set();

      let total = 0;
      for (const o of orders.rows) {
        const minWeight = parseFloat(cleaner.min_weight) || 10;
        // Most extras are a flat charge: brought in on their own, the order is that charge
        // and nothing else. An item flagged "counts as laundry" on the Extras tab (a small
        // rug) is washed like ordinary clothes, so an order holding only those owes the
        // cleaner's weight minimum. Inside a weighed order either kind adds only its price.
        const laundryLike = (o.extras || []).some(id => extrasMap[id] && extrasMap[id].counts_as_laundry);
        const billedWeight = Math.max(parseFloat(o.weight) || 0,
          (parseFloat(o.weight) > 0 || laundryLike) ? minWeight : 0);
        const base = billedWeight * parseFloat(cleaner.rate) * (o.service_type === 'same-day' ? (settings.sameDayMult || 1) : 1);
        const extrasTotal = (o.extras || []).reduce((sum, id) => {
          const customPrice = cleanerPrices[id];
          return sum + (customPrice !== undefined ? customPrice : parseFloat(extrasMap[id]?.price || 0));
        }, 0);
        total += base + extrasTotal + parseFloat(o.price_adjustment || 0);
        
        if (o.pickup_date) {
          uniquePickupDates.add(o.pickup_date.toISOString().split('T')[0]);
        }
      }

      if (cleaner.congestion_zone) {
        const congestionDays = uniquePickupDates.size;
        total += congestionDays * parseFloat(cleaner.congestion_rate || 5);
      }
      if (cleaner.delivery_charge) {
        total += uniquePickupDates.size * parseFloat(cleaner.delivery_rate || 0);
      }

      // The contract price replaces everything computed above. Weight, extras,
      // congestion and delivery are all inside the agreed figure.
      if (flatRate > 0) total = flatRate;

      // Reuse the number this cleaner/week already had; only a genuinely new invoice
      // draws from the sequence. On conflict the number is left alone entirely.
      const kept = keptNumbers[cleaner.id];

      // Some customers came with an invoice sequence of their own, run long before
      // this app existed (Life Skills is on #167). Draw from that series instead of
      // the house one - but only for a row that does not already exist, or a repeated
      // Generate would burn a number the customer never sees.
      let seriesNo = null;
      if (!kept && cleaner.invoice_series_next) {
        const already = await pool.query(
          'SELECT 1 FROM invoice_tracking WHERE cleaner_id = $1 AND week_start = $2',
          [cleaner.id, week_start]);
        if (already.rows.length === 0) {
          const bump = await pool.query(
            `UPDATE cleaners SET invoice_series_next = invoice_series_next + 1
             WHERE id = $1 AND invoice_series_next IS NOT NULL
             RETURNING invoice_series_next - 1 AS used`, [cleaner.id]);
          if (bump.rows.length) seriesNo = bump.rows[0].used;
        }
      }

      await pool.query(
        `INSERT INTO invoice_tracking (cleaner_id, week_start, week_end, invoice_amount, billing_cycle, invoice_no, invoice_no_at)
         VALUES ($1, $2, $3, $4, $5,
                 COALESCE($6::int, nextval('invoice_no_seq')),
                 COALESCE($7::timestamp, NOW()))
         ON CONFLICT (cleaner_id, week_start) DO UPDATE
           SET invoice_amount = $4, week_end = $3, billing_cycle = $5`,
        [cleaner.id, week_start, week_end, total, billing_cycle || 'weekly',
         kept ? kept.no : seriesNo, kept ? kept.at : null]
      );
      generated++;
    }
    res.json({ generated, noOrders, blockedPaid, considered: cleaners.rows.length });
  } catch (err) {
    console.error('Generate week error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// MONTHLY VIEW
//
// Two genuinely different things are served here:
//
//   A) TRUE MONTHLY cleaners (cleaners.billing_cycle='monthly').
//      Lincoln Plaza and Harlem. The billable document IS the calendar month,
//      1st to last day. Those stored monthly rows are the record of truth and
//      are returned as-is. Their weekly rows (if any) are NOT the receivable.
//
//   B) WEEKLY cleaners who batch one payment per month (settles_monthly=true).
//      Golden Star. The billable documents are the WEEKLY invoices - they just
//      write one check covering several. So the month here is COMPUTED from the
//      weekly rows and is never stored. Marking the month paid marks its weeks.
//
// Keeping these separate is what stops the double counting: group B has no
// monthly row to collide with its weeks, and group A has no weeks counted.
//
// Month assignment for group B is by week_start, so a week straddling a month
// boundary (Mon Mar 30 - Sat Apr 4) belongs wholly to March. Every week lands in
// exactly one month, so nothing is split and nothing is counted twice.
// ---------------------------------------------------------------------------
app.get('/api/invoice-tracking/monthly-rollup', authenticate, requirePerm('invoices'), async (req, res) => {
  const { cleaner_id } = req.query;
  try {
    const params = [];
    let cidFilter = '';
    if (cleaner_id) { params.push(parseInt(cleaner_id)); cidFilter = ' AND it.cleaner_id = $' + params.length; }

    // GROUP A - stored calendar-month rows for true monthly cleaners
    const stored = await pool.query(`
      SELECT it.id, it.cleaner_id, c.name AS cleaner_name, c.route,
             TO_CHAR(it.week_start,'YYYY-MM-DD') AS week_start,
             TO_CHAR(it.week_end,'YYYY-MM-DD')   AS week_end,
             it.invoice_amount, it.amount_paid, it.status, it.notes, it.invoice_no,
             TO_CHAR(it.paid_date,'YYYY-MM-DD')  AS paid_date
      FROM invoice_tracking it JOIN cleaners c ON c.id = it.cleaner_id
      WHERE COALESCE(c.billing_cycle,'weekly') = 'monthly'
        AND COALESCE(it.billing_cycle,'weekly') = 'monthly'${cidFilter}
      ORDER BY it.week_start DESC, c.name`, params);

    // GROUP B - computed roll-up of weekly rows for cleaners who settle in batches.
    //
    // Batches are ROLLING cycles of cycle_weeks weeks (4 by default), NOT calendar
    // months. Golden Star pays every four weeks, so a 1st-to-31st grouping put the
    // wrong weeks together - a calendar month holds 4 or 5 Mondays and drifts against
    // a four-week cycle, which has 13 periods a year, not 12.
    //
    //   cycle_start = anchor + floor((week_start - anchor) / span) * span
    //   span        = cycle_weeks * 7 days
    //   cycle_end   = cycle_start + span - 2  (the Saturday that ends the last week)
    //
    // anchor is the cleaner's cycle_anchor, or their earliest invoiced Monday.
    // Setting cycle_weeks = 0 keeps the old calendar-month behaviour.
    const rolled = await pool.query(`
      WITH anch AS (
        SELECT it.cleaner_id,
               COALESCE(c.cycle_anchor, MIN(it.week_start)) AS anchor,
               GREATEST(COALESCE(c.cycle_weeks,4),0)        AS wks
        FROM invoice_tracking it JOIN cleaners c ON c.id = it.cleaner_id
        WHERE COALESCE(it.billing_cycle,'weekly') = 'weekly'
        GROUP BY it.cleaner_id, c.cycle_anchor, c.cycle_weeks
      ),
      cyc AS (
        SELECT it.*, c.name AS cleaner_name, c.route,
               CASE WHEN a.wks = 0
                    THEN DATE_TRUNC('month', it.week_start)::date
                    ELSE a.anchor + (FLOOR((it.week_start - a.anchor)::numeric / (a.wks*7))::int * (a.wks*7))
               END AS cycle_start,
               a.wks
        FROM invoice_tracking it
        JOIN cleaners c ON c.id = it.cleaner_id
        JOIN anch a     ON a.cleaner_id = it.cleaner_id
        WHERE COALESCE(c.billing_cycle,'weekly') = 'weekly'
          AND c.settles_monthly = true
          AND COALESCE(it.billing_cycle,'weekly') = 'weekly'${cidFilter}
      )
      SELECT it.cleaner_id, it.cleaner_name, it.route,
             TO_CHAR(it.cycle_start,'YYYY-MM-DD') AS week_start,
             TO_CHAR(CASE WHEN it.wks = 0
                          THEN (it.cycle_start + INTERVAL '1 month - 1 day')::date
                          ELSE it.cycle_start + (it.wks*7 - 2)
                     END,'YYYY-MM-DD') AS week_end,
             MAX(it.wks)::int                                AS cycle_weeks,
             COUNT(*)::int                                   AS week_count,
             COUNT(*) FILTER (WHERE it.status = 'paid')::int  AS weeks_paid,
             COUNT(*) FILTER (WHERE it.status = 'partial')::int AS weeks_partial,
             SUM(it.invoice_amount) AS invoice_amount,
             SUM(it.amount_paid)    AS amount_paid,
             -- Balance counts ONLY weeks still marked unpaid. A week settled as
             -- 'partial' is closed business - the cleaner paid what they paid and no
             -- more is expected - so it contributes zero. Without this a month showed
             -- $0.00 due the moment any week was paid, hiding real outstanding weeks.
             SUM(CASE WHEN it.status = 'unpaid' THEN it.invoice_amount - it.amount_paid ELSE 0 END) AS balance_due,
             TO_CHAR(MAX(it.paid_date),'YYYY-MM-DD') AS paid_date,
             JSON_AGG(JSON_BUILD_OBJECT(
               'id', it.id,
               'week_start', TO_CHAR(it.week_start,'YYYY-MM-DD'),
               'week_end',   TO_CHAR(it.week_end,'YYYY-MM-DD'),
               'invoice_amount', it.invoice_amount,
               'amount_paid',    it.amount_paid,
               'status', it.status,
               'notes',  it.notes,
               'invoice_no', it.invoice_no
             ) ORDER BY it.week_start) AS weeks
      FROM cyc it
      GROUP BY it.cleaner_id, it.cleaner_name, it.route, it.cycle_start, it.wks
      ORDER BY it.cycle_start DESC, it.cleaner_name`, params);

    const out = [];
    stored.rows.forEach(r => out.push(Object.assign({}, r, {
      is_rollup: false, week_count: 1, weeks: null, source: 'calendar-month'
    })));
    rolled.rows.forEach(r => {
      let status = 'unpaid';
      if (r.week_count > 0 && r.weeks_paid === r.week_count) status = 'paid';
      else if (r.weeks_paid > 0 || r.weeks_partial > 0 || parseFloat(r.amount_paid || 0) > 0) status = 'partial';
      out.push(Object.assign({}, r, {
        // Synthetic id: these rows do not exist in the table, so they can never be
        // PUT or DELETEd by id. The frontend routes them to /mark-month-paid instead.
        id: 'rollup-' + r.cleaner_id + '-' + r.week_start,
        is_rollup: true, status, notes: null, source: 'weeks-rolled-up'
      }));
    });
    out.sort((a, b) => (b.week_start || '').localeCompare(a.week_start || '') ||
                       (a.cleaner_name || '').localeCompare(b.cleaner_name || ''));
    res.json(out);
  } catch (err) {
    console.error('Monthly rollup error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Mark every WEEKLY row inside one calendar month paid/unpaid in a single transaction.
// This is the "don't make me click Paid four times" action. An explicit amount_paid is
// distributed oldest week first so a short check lands as partial on the last week.
app.post('/api/invoice-tracking/mark-month-paid', authenticate, requirePerm('invoices'), async (req, res) => {
  const { cleaner_id, month_start, month_end, status, paid_date, amount_paid, notes } = req.body;
  if (!cleaner_id || !month_start) return res.status(400).json({ error: 'cleaner_id and month_start are required' });
  const payDate = paid_date || new Date().toISOString().split('T')[0];
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Select by the period's actual START..END, not by calendar month. A rolling
    // four-week cycle crosses month boundaries, so matching on DATE_TRUNC('month')
    // would mark the wrong weeks paid. month_end comes from the roll-up row; if it
    // is missing this falls back to the calendar month for backward compatibility.
    const weeks = month_end
      ? await client.query(
          `SELECT id, invoice_amount, amount_paid FROM invoice_tracking
           WHERE cleaner_id = $1 AND COALESCE(billing_cycle,'weekly') = 'weekly'
             AND week_start >= $2::date AND week_start <= $3::date
           ORDER BY week_start`, [cleaner_id, month_start, month_end])
      : await client.query(
          `SELECT id, invoice_amount, amount_paid FROM invoice_tracking
           WHERE cleaner_id = $1 AND COALESCE(billing_cycle,'weekly') = 'weekly'
             AND DATE_TRUNC('month', week_start) = DATE_TRUNC('month', $2::date)
           ORDER BY week_start`, [cleaner_id, month_start]);

    if (weeks.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'No weekly invoices found in that month for this cleaner' });
    }

    let updated = 0, applied = 0;

    if (status === 'unpaid') {
      for (const w of weeks.rows) {
        await client.query(
          `UPDATE invoice_tracking SET amount_paid = 0, paid_date = NULL, status = 'unpaid' WHERE id = $1`, [w.id]);
        updated++;
      }
    } else if (amount_paid !== undefined && amount_paid !== null && amount_paid !== '') {
      // Partial / explicit amount: fill oldest weeks first until the money runs out.
      let remaining = parseFloat(amount_paid) || 0;
      for (const w of weeks.rows) {
        const amt = parseFloat(w.invoice_amount) || 0;
        const take = Math.min(amt, Math.max(remaining, 0));
        const st = take + 0.005 >= amt && amt > 0 ? 'paid' : (take > 0 ? 'partial' : 'unpaid');
        // paid_date is resolved here rather than in a SQL CASE. Reusing $2 both as the
        // status value and inside a CASE comparison made Postgres fail with
        // "inconsistent types deduced for parameter $2".
        const pd = st === 'unpaid' ? null : payDate;
        await client.query(
          `UPDATE invoice_tracking SET amount_paid = $1, status = $2, paid_date = $3,
             notes = COALESCE($4, notes) WHERE id = $5`,
          [take.toFixed(2), st, pd, notes || null, w.id]);
        remaining -= take; applied += take; updated++;
      }
    } else {
      // Plain "mark the month paid in full"
      for (const w of weeks.rows) {
        await client.query(
          `UPDATE invoice_tracking SET amount_paid = invoice_amount, paid_date = $1,
             status = 'paid', notes = COALESCE($2, notes) WHERE id = $3`,
          [payDate, notes || null, w.id]);
        applied += parseFloat(w.invoice_amount) || 0;
        updated++;
      }
    }

    await client.query('COMMIT');
    res.json({ success: true, weeks_updated: updated, amount_applied: Math.round(applied * 100) / 100 });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Mark month paid error:', err);
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

// ---------------------------------------------------------------------------
// INVOICE DRIFT
//
// invoice_tracking.invoice_amount is a SNAPSHOT, frozen when "Generate from Orders"
// ran. The printed invoice at /reports/invoice recomputes from the orders table every
// time it is opened. So any order added, edited, re-weighed or deleted AFTER the
// invoice was generated makes the Payments figure disagree with the document - and
// nothing said so.
//
// The snapshot is deliberately kept as the receivable: it is what the cleaner was
// actually handed and owes. This endpoint just surfaces where the two have parted
// company, so a stale figure can be spotted and re-synced on purpose.
// ---------------------------------------------------------------------------
app.get('/api/invoice-tracking/drift', authenticate, requirePerm('invoices'), async (req, res) => {
  try {
    const { since } = req.query;
    const params = [];
    let sinceFilter = '';
    if (since) { params.push(since); sinceFilter = ' AND it.week_start >= $' + params.length; }
    params.push(ORDER_RETENTION_DAYS);
    const retParam = '$' + params.length;

    // Recompute each stored weekly invoice straight from the orders it covers, using
    // the same rules as generate-week: min weight, same-day multiplier, per-cleaner
    // extra prices, price adjustments, and a congestion charge per distinct pickup day.
    const rows = await pool.query(`
      WITH s AS (SELECT key, value FROM settings WHERE key = 'sameDayMult'),
      live AS (
        SELECT it.id,
               COALESCE(SUM(
                 GREATEST(o.weight, CASE WHEN o.weight > 0 OR EXISTS (
                            SELECT 1 FROM extras ex
                            WHERE ex.id = ANY(o.extras) AND ex.counts_as_laundry IS TRUE)
                          THEN c.min_weight ELSE 0 END)
                 * c.rate
                 * CASE WHEN o.service_type = 'same-day'
                        THEN COALESCE((SELECT value::numeric FROM s), 1) ELSE 1 END
                 + COALESCE(o.price_adjustment, 0)
                 + COALESCE((
                     SELECT SUM(COALESCE(ce.custom_price, e.price))
                     FROM UNNEST(o.extras) AS ex(eid)
                     JOIN extras e ON e.id = ex.eid
                     LEFT JOIN cleaner_extras ce ON ce.extra_id = e.id AND ce.cleaner_id = c.id
                   ), 0)
               ), 0) AS orders_total,
               COUNT(o.id) AS order_count,
               COUNT(DISTINCT o.pickup_date) FILTER (WHERE c.congestion_zone) AS cong_days,
               MAX(c.congestion_rate) AS cong_rate,
               -- Delivery mirrors congestion: one fee per distinct pickup day.
               COUNT(DISTINCT o.pickup_date) FILTER (WHERE c.delivery_charge) AS del_stops,
               MAX(c.delivery_rate) AS del_rate
        FROM invoice_tracking it
        JOIN cleaners c ON c.id = it.cleaner_id
        LEFT JOIN orders o
          ON o.cleaner_id = it.cleaner_id
         AND o.deleted_at IS NULL
         AND o.pickup_date >= it.week_start
         AND o.pickup_date <= (it.week_end + CASE WHEN EXTRACT(DOW FROM it.week_end) = 6 THEN 1 ELSE 0 END)
        WHERE COALESCE(it.billing_cycle,'weekly') = 'weekly'${sinceFilter}
        GROUP BY it.id
      )
      SELECT it.id, it.cleaner_id, c.name AS cleaner_name,
             TO_CHAR(it.week_start,'YYYY-MM-DD') AS week_start,
             TO_CHAR(it.week_end,'YYYY-MM-DD')   AS week_end,
             it.status, it.amount_paid,
             ROUND(it.invoice_amount, 2)                                   AS stored_amount,
             ROUND(live.orders_total + COALESCE(live.cong_days,0) * COALESCE(live.cong_rate,0) + COALESCE(live.del_stops,0) * COALESCE(live.del_rate,0), 2) AS live_amount,
             ROUND(live.orders_total + COALESCE(live.cong_days,0) * COALESCE(live.cong_rate,0) + COALESCE(live.del_stops,0) * COALESCE(live.del_rate,0) - it.invoice_amount, 2) AS difference
      FROM invoice_tracking it
      JOIN cleaners c ON c.id = it.cleaner_id
      JOIN live ON live.id = it.id
      WHERE ABS(live.orders_total + COALESCE(live.cong_days,0) * COALESCE(live.cong_rate,0) + COALESCE(live.del_stops,0) * COALESCE(live.del_rate,0) - it.invoice_amount) > 0.01
        -- CRITICAL: orders are purged after ORDER_RETENTION_DAYS. order_count > 0 only
        -- catches a week that lost ALL its orders. Retention deletes day by day, so a
        -- week sitting ON the cliff keeps some days and loses others, recomputes LOW,
        -- and was being reported as drift on invoices that are correct and already paid.
        -- Pressing Update on one of those would overwrite a real receivable with a
        -- figure derived from half a week of data. Only weeks whose every day is still
        -- inside the retention window can be recomputed at all.
        AND live.order_count > 0
        AND it.week_start >= CURRENT_DATE - (INTERVAL '1 day' * ${retParam}::int)
        -- A paid invoice is closed business. It is never rebilled, so a difference on
        -- it is information nobody acts on - and the Update button beside it would
        -- overwrite a settled figure. Unpaid weeks only.
        AND it.status = 'unpaid'
        -- A flat-rate invoice is a contract price. It never derives from the orders,
        -- so re-pricing it from them would report drift on every single period.
        AND COALESCE(c.flat_monthly_rate, 0) = 0
      ORDER BY ABS(live.orders_total + COALESCE(live.cong_days,0) * COALESCE(live.cong_rate,0) + COALESCE(live.del_stops,0) * COALESCE(live.del_rate,0) - it.invoice_amount) DESC
      LIMIT 500`, params);

    const total = rows.rows.reduce((s, r) => s + parseFloat(r.difference || 0), 0);
    // A cleaner whose every week drifts the same direction almost certainly had a
    // RATE or price change, not edited orders: the recompute always prices orders at
    // today's rate, so raising a rate retroactively "drifts" all of their history.
    const byCleaner = {};
    rows.rows.forEach(r => {
      const k = r.cleaner_name;
      if (!byCleaner[k]) byCleaner[k] = { n: 0, pos: 0, neg: 0 };
      byCleaner[k].n++;
      if (parseFloat(r.difference) > 0) byCleaner[k].pos++; else byCleaner[k].neg++;
    });
    const rateSuspects = Object.keys(byCleaner).filter(k =>
      byCleaner[k].n >= 3 && (byCleaner[k].pos === 0 || byCleaner[k].neg === 0));
    res.json({ count: rows.rows.length, net_difference: Math.round(total * 100) / 100,
               rows: rows.rows, rate_suspects: rateSuspects });
  } catch (err) {
    console.error('Drift check error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Re-sync one stored invoice to what its orders now add up to.
app.post('/api/invoice-tracking/:id/resync', authenticate, requirePerm('invoices'), async (req, res) => {
  try {
    const r = await pool.query('SELECT cleaner_id, week_start, week_end, status FROM invoice_tracking WHERE id = $1', [req.params.id]);
    if (!r.rows.length) return res.status(404).json({ error: 'Invoice record not found' });
    const rec = r.rows[0];

    const ws = rec.week_start.toISOString().split('T')[0];
    let we = rec.week_end.toISOString().split('T')[0];
    const weEnd = new Date(we + 'T12:00:00');
    if (weEnd.getDay() === 6) { weEnd.setDate(weEnd.getDate() + 1); we = weEnd.toISOString().split('T')[0]; }

    const c = (await pool.query('SELECT * FROM cleaners WHERE id = $1', [rec.cleaner_id])).rows[0];
    const orders = (await pool.query(
      `SELECT weight, service_type, pickup_date, extras, price_adjustment FROM orders
       WHERE cleaner_id = $1 AND pickup_date >= $2 AND pickup_date <= $3 AND deleted_at IS NULL`,
      [rec.cleaner_id, ws, we])).rows;

    const exMap = {};
    (await pool.query('SELECT * FROM extras')).rows.forEach(e => { exMap[e.id] = e; });
    const cePrices = {};
    (await pool.query('SELECT * FROM cleaner_extras WHERE cleaner_id = $1', [rec.cleaner_id])).rows
      .forEach(ce => { cePrices[ce.extra_id] = parseFloat(ce.custom_price); });
    const settings = {};
    (await pool.query('SELECT * FROM settings')).rows.forEach(s => { const v = parseFloat(s.value); if (!isNaN(v)) settings[s.key] = v; });

    // Refuse to re-sync a week whose orders have already been purged (90-day
    // retention). Recomputing from nothing would overwrite a real receivable with $0.
    if (orders.length === 0) {
      return res.status(409).json({
        error: 'The orders for this week are no longer stored (they are removed after 90 days), so this invoice cannot be recalculated. The amount on record has been left unchanged.',
        code: 'NO_SOURCE_ORDERS'
      });
    }

    const days = new Set();
    let total = 0;
    for (const o of orders) {
      const minW = parseFloat(c.min_weight) || 10;
      const billed = Math.max(parseFloat(o.weight), parseFloat(o.weight) > 0 ? minW : 0);
      const base = billed * parseFloat(c.rate) * (o.service_type === 'same-day' ? (settings.sameDayMult || 1) : 1);
      const ex = (o.extras || []).reduce((s, id) =>
        s + (cePrices[id] !== undefined ? cePrices[id] : parseFloat(exMap[id] ? exMap[id].price : 0)), 0);
      total += base + ex + parseFloat(o.price_adjustment || 0);
      if (o.pickup_date) days.add(o.pickup_date.toISOString().split('T')[0]);
    }
    if (c.congestion_zone) total += days.size * parseFloat(c.congestion_rate || 5);
    if (c.delivery_charge) total += days.size * parseFloat(c.delivery_rate || 0);

    const upd = await pool.query(
      'UPDATE invoice_tracking SET invoice_amount = $1 WHERE id = $2 RETURNING id, invoice_amount',
      [total.toFixed(2), req.params.id]);
    res.json({ success: true, id: upd.rows[0].id, invoice_amount: upd.rows[0].invoice_amount, orders_counted: orders.length });
  } catch (err) {
    console.error('Resync error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// MIGRATION - retire stored monthly rows for cleaners who actually settle weekly.
//
// Every cleaner currently flagged billing_cycle='monthly' EXCEPT the true monthly
// ones is converted to: billing_cycle='weekly' + settles_monthly=true. Any payment
// sitting on their monthly row is reallocated across that month's weekly rows,
// oldest first, then the monthly row is deleted.
//
// dry_run (the default) performs NO writes - it reports exactly what would happen.
// Send {"dry_run": false} to apply.
// ---------------------------------------------------------------------------
// Bring a flat-rate customer's past months onto the books. They were invoiced long
// before this app, on their own number series, so the history has to be entered rather
// than generated. Always called twice: once with preview, once to commit.
app.post('/api/invoice-tracking/backfill-flat', authenticate, requirePerm('invoices'), async (req, res) => {
  const { cleaner_id, start_month, end_month, amount, first_invoice_no, mark_paid, preview } = req.body;
  try {
    if (!cleaner_id || !start_month || !end_month) return res.status(400).json({ error: 'Pick the cleaner and the first and last month.' });
    const amt = parseFloat(amount);
    if (!(amt > 0)) return res.status(400).json({ error: 'Enter the monthly amount.' });
    const c = await pool.query('SELECT * FROM cleaners WHERE id = $1', [cleaner_id]);
    if (!c.rows.length) return res.status(404).json({ error: 'Cleaner not found' });

    const [sy, sm] = String(start_month).split('-').map(Number);
    const [ey, em] = String(end_month).split('-').map(Number);
    if (!sy || !sm || !ey || !em) return res.status(400).json({ error: 'Months must look like 2026-01.' });

    let no = parseInt(first_invoice_no);
    const rows = [];
    let y = sy, m = sm;
    while (y < ey || (y === ey && m <= em)) {
      const first = new Date(Date.UTC(y, m - 1, 1));
      const last  = new Date(Date.UTC(y, m, 0));
      const ws = first.toISOString().split('T')[0];
      const we = last.toISOString().split('T')[0];
      const existing = await pool.query(
        'SELECT invoice_amount, status, invoice_no FROM invoice_tracking WHERE cleaner_id = $1 AND week_start = $2', [cleaner_id, ws]);
      rows.push({
        month: ws.slice(0, 7), week_start: ws, week_end: we,
        amount: amt,
        invoice_no: Number.isFinite(no) ? no : null,
        already: existing.rows.length > 0,
        existing_amount: existing.rows.length ? parseFloat(existing.rows[0].invoice_amount) : null,
        existing_status: existing.rows.length ? existing.rows[0].status : null
      });
      if (Number.isFinite(no)) no++;
      m++; if (m > 12) { m = 1; y++; }
      if (rows.length > 60) break;
    }

    if (preview) {
      return res.json({ preview: true, cleaner: c.rows[0].name, rows,
        willCreate: rows.filter(r => !r.already).length,
        willSkip: rows.filter(r => r.already).length,
        total: rows.filter(r => !r.already).length * amt });
    }

    let created = 0, skipped = 0;
    for (const r of rows) {
      if (r.already) { skipped++; continue; }
      await pool.query(
        `INSERT INTO invoice_tracking
           (cleaner_id, week_start, week_end, invoice_amount, amount_paid, status, paid_date, billing_cycle, invoice_no, invoice_no_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'monthly',$8,NOW())
         ON CONFLICT (cleaner_id, week_start) DO NOTHING`,
        [cleaner_id, r.week_start, r.week_end, r.amount,
         mark_paid ? r.amount : 0, mark_paid ? 'paid' : 'unpaid',
         mark_paid ? r.week_end : null, r.invoice_no]);
      created++;
    }

    // Push the cleaner's live counter past every number this backfill used, so the
    // next invoice generated cannot reuse one that has already been sent out.
    // Only ever moves forward - a counter already ahead is left alone.
    let seriesSetTo = null;
    const highest = rows.reduce((h, r) => (Number.isFinite(r.invoice_no) && r.invoice_no > h ? r.invoice_no : h), 0);
    if (created > 0 && highest > 0) {
      const up = await pool.query(
        `UPDATE cleaners
            SET invoice_series_next = GREATEST(COALESCE(invoice_series_next, 0), $2)
          WHERE id = $1
          RETURNING invoice_series_next`, [cleaner_id, highest + 1]);
      if (up.rows.length) seriesSetTo = up.rows[0].invoice_series_next;
    }

    res.json({ created, skipped, total: created * amt, seriesSetTo });
  } catch (err) {
    console.error('Backfill flat error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Correct a stored invoice number. The number is frozen at generation on purpose,
// so this is the only way to fix one issued under the wrong series. The unique
// index would reject a clash with a 500; catch it here and name the conflict.
app.put('/api/invoice-tracking/:id/invoice-no', authenticate, adminOnly, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const raw = req.body.invoice_no;
  const want = (raw === '' || raw === null || raw === undefined) ? null : parseInt(raw, 10);
  if (!Number.isFinite(id)) return res.status(400).json({ error: 'Bad invoice id.' });
  if (want !== null && (!Number.isFinite(want) || want < 1))
    return res.status(400).json({ error: 'Invoice number must be a whole number above zero, or blank to clear it.' });
  try {
    const row = await pool.query(
      `SELECT it.id, it.invoice_no, it.week_start, it.week_end, c.name
         FROM invoice_tracking it JOIN cleaners c ON c.id = it.cleaner_id
        WHERE it.id = $1`, [id]);
    if (!row.rows.length) return res.status(404).json({ error: 'That invoice no longer exists.' });

    if (want !== null) {
      const clash = await pool.query(
        `SELECT it.id, c.name, it.week_start FROM invoice_tracking it
           JOIN cleaners c ON c.id = it.cleaner_id
          WHERE it.invoice_no = $1 AND it.id <> $2 LIMIT 1`, [want, id]);
      if (clash.rows.length) {
        const k = clash.rows[0];
        // pg hands back a Date here. Date.toString() begins "Thu Oct 01 ...", so
        // splitting on 'T' eats the whole string - toISOString is the only form
        // where the T is the date/time separator.
        const when = (k.week_start instanceof Date)
          ? k.week_start.toISOString().split('T')[0]
          : String(k.week_start || '').slice(0, 10);
        return res.status(409).json({
          error: 'Invoice #' + want + ' is already on ' + k.name + "'s invoice for " +
                 when + '. Invoice numbers are unique across every customer.' });
      }
    }

    const up = await pool.query(
      `UPDATE invoice_tracking SET invoice_no = $2, invoice_no_at = NOW() WHERE id = $1
       RETURNING invoice_no`, [id, want]);

    // Keep the customer's own counter ahead of a number just placed by hand,
    // so the next generated invoice cannot land on it.
    if (want !== null) {
      await pool.query(
        `UPDATE cleaners SET invoice_series_next = GREATEST(COALESCE(invoice_series_next, 0), $2)
          WHERE id = (SELECT cleaner_id FROM invoice_tracking WHERE id = $1)
            AND invoice_series_next IS NOT NULL`, [id, want + 1]);
    }
    res.json({ ok: true, was: row.rows[0].invoice_no, now: up.rows[0].invoice_no, cleaner: row.rows[0].name });
  } catch (err) {
    if (err.code === '23505')
      return res.status(409).json({ error: 'Invoice #' + want + ' is already used by another invoice.' });
    console.error('Invoice-no edit error:', err);
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/invoice-tracking/migrate-monthly', authenticate, adminOnly, async (req, res) => {
  const dryRun = req.body.dry_run !== false;
  // Cleaners whose billable unit really is the 1st-to-last-day calendar month.
  const trueMonthly = Array.isArray(req.body.true_monthly) && req.body.true_monthly.length
    ? req.body.true_monthly : ['Lincoln Plaza', 'Harlem'];
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const cleaners = await client.query(
      `SELECT id, name, COALESCE(billing_cycle,'weekly') AS billing_cycle, COALESCE(settles_monthly,false) AS settles_monthly
       FROM cleaners WHERE COALESCE(billing_cycle,'weekly') = 'monthly' ORDER BY name`);

    const isTrueMonthly = (nm) => trueMonthly.some(t =>
      String(nm || '').toLowerCase().includes(String(t).toLowerCase()));

    const keep = [], convert = [];
    cleaners.rows.forEach(c => (isTrueMonthly(c.name) ? keep : convert).push(c));

    const log = [];
    let rowsDeleted = 0, reallocated = 0, orphansKept = 0;

    for (const c of convert) {
      const monthlies = await client.query(
        `SELECT id, TO_CHAR(week_start,'YYYY-MM-DD') AS month_start, invoice_amount, amount_paid,
                TO_CHAR(paid_date,'YYYY-MM-DD') AS paid_date, status
         FROM invoice_tracking
         WHERE cleaner_id = $1 AND billing_cycle = 'monthly' ORDER BY week_start`, [c.id]);

      for (const m of monthlies.rows) {
        const weeks = await client.query(
          `SELECT id, TO_CHAR(week_start,'YYYY-MM-DD') AS week_start, invoice_amount, amount_paid, status
           FROM invoice_tracking
           WHERE cleaner_id = $1 AND COALESCE(billing_cycle,'weekly') = 'weekly'
             AND DATE_TRUNC('month', week_start) = DATE_TRUNC('month', $2::date)
           ORDER BY week_start`, [c.id, m.month_start]);

        const monthPaid = parseFloat(m.amount_paid || 0);
        const entry = {
          cleaner: c.name, month: m.month_start,
          monthly_amount: parseFloat(m.invoice_amount || 0),
          monthly_paid: monthPaid,
          weekly_rows_found: weeks.rows.length,
          weekly_total: weeks.rows.reduce((s, w) => s + parseFloat(w.invoice_amount || 0), 0),
          applied: [], action: ''
        };

        if (weeks.rows.length === 0) {
          // No weeks to carry the money or the amount - deleting would lose the record.
          entry.action = 'KEPT - no weekly invoices exist for this month';
          orphansKept++; log.push(entry); continue;
        }

        let remaining = monthPaid;
        for (const w of weeks.rows) {
          if (remaining <= 0.005) break;
          const owed = parseFloat(w.invoice_amount || 0) - parseFloat(w.amount_paid || 0);
          if (owed <= 0.005) continue;
          const apply = Math.min(owed, remaining);
          const newPaid = parseFloat(w.amount_paid || 0) + apply;
          const newStatus = newPaid + 0.005 >= parseFloat(w.invoice_amount || 0) ? 'paid' : 'partial';
          if (!dryRun) {
            await client.query(
              `UPDATE invoice_tracking SET amount_paid = $1, status = $2,
                 paid_date = COALESCE(paid_date, $3::date) WHERE id = $4`,
              [newPaid.toFixed(2), newStatus, m.paid_date || new Date().toISOString().split('T')[0], w.id]);
          }
          entry.applied.push({ week_start: w.week_start, amount: Math.round(apply * 100) / 100, new_status: newStatus });
          remaining -= apply; reallocated += apply;
        }
        entry.unapplied = Math.round(remaining * 100) / 100;
        entry.action = 'DELETED monthly row, payments moved onto the weeks';
        if (!dryRun) await client.query('DELETE FROM invoice_tracking WHERE id = $1', [m.id]);
        rowsDeleted++; log.push(entry);
      }

      if (!dryRun) {
        await client.query(
          `UPDATE cleaners SET billing_cycle = 'weekly', settles_monthly = true WHERE id = $1`, [c.id]);
      }
    }

    const result = {
      dry_run: dryRun,
      kept_as_true_monthly: keep.map(c => c.name),
      converted_to_weekly_pays_monthly: convert.map(c => c.name),
      monthly_rows_deleted: rowsDeleted,
      monthly_rows_kept_no_weeks: orphansKept,
      payments_reallocated: Math.round(reallocated * 100) / 100,
      log
    };

    if (dryRun) await client.query('ROLLBACK'); else await client.query('COMMIT');
    res.json(result);
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Migrate monthly error:', err);
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

app.put('/api/invoice-tracking/:id', authenticate, requirePerm('invoices'), async (req, res) => {
  const { amount_paid, paid_date, status, notes } = req.body;
  try {
    const result = await pool.query(
      'UPDATE invoice_tracking SET amount_paid=$1, paid_date=$2, status=$3, notes=$4 WHERE id=$5 RETURNING *',
      [amount_paid, paid_date, status, notes, req.params.id]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Find/remove weekly records belonging to cleaners whose billable unit is the
// calendar month (Lincoln Plaza, Harlem). For those, a weekly row IS a duplicate.
//
// SAFETY GUARD - settles_monthly cleaners are excluded. For a cleaner like Golden Star
// the weekly rows are the actual receivable and the "month" is only a payment batch,
// so deleting their unpaid weeks would wipe out live money owed. Before this guard
// existed, flagging such a cleaner 'monthly' put their receivables one click from
// deletion. Do not remove it.
app.get('/api/invoice-tracking/mismatched', authenticate, adminOnly, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT it.id, it.week_start, it.week_end, it.invoice_amount, it.status, c.name as cleaner_name
      FROM invoice_tracking it JOIN cleaners c ON it.cleaner_id = c.id
      WHERE COALESCE(c.billing_cycle,'weekly') = 'monthly'
        AND COALESCE(c.settles_monthly,false) = false
        AND COALESCE(it.billing_cycle,'weekly') = 'weekly'
        AND it.status != 'paid'
        -- A weekly row is only a DUPLICATE if a monthly invoice actually covers the
        -- same dates. Without this, flipping a cleaner to 'monthly' by mistake put
        -- their live unpaid weeks one click from deletion - the flags said "monthly"
        -- while the money still sat in weekly rows. Prove the duplicate exists.
        AND EXISTS (
          SELECT 1 FROM invoice_tracking m
          WHERE m.cleaner_id = it.cleaner_id
            AND COALESCE(m.billing_cycle,'weekly') = 'monthly'
            AND m.week_start <= it.week_start
            AND m.week_end   >= it.week_end
        )
      ORDER BY c.name, it.week_start`);
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/invoice-tracking/mismatched', authenticate, adminOnly, async (req, res) => {
  try {
    const result = await pool.query(`
      DELETE FROM invoice_tracking it USING cleaners c
      WHERE it.cleaner_id = c.id
        AND COALESCE(c.billing_cycle,'weekly') = 'monthly'
        AND COALESCE(c.settles_monthly,false) = false
        AND COALESCE(it.billing_cycle,'weekly') = 'weekly'
        AND it.status != 'paid'
      RETURNING it.id`);
    res.json({ success: true, deleted: result.rows.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Bulk delete unpaid invoice records before a date
app.delete('/api/invoice-tracking/bulk-unpaid', authenticate, adminOnly, async (req, res) => {
  const { before_date, billing_cycle } = req.query;
  if (!before_date) return res.status(400).json({ error: 'before_date required' });
  try {
    const result = await pool.query(
      "DELETE FROM invoice_tracking WHERE status != 'paid' AND week_start < $1 AND COALESCE(billing_cycle, 'weekly') = $2 RETURNING id",
      [before_date, billing_cycle || 'weekly']
    );
    res.json({ success: true, deleted: result.rows.length });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

app.delete('/api/invoice-tracking/:id', authenticate, requirePerm('invoices'), async (req, res) => {
  try {
    await pool.query('DELETE FROM invoice_tracking WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Export database
app.get('/api/export-database', authenticate, adminOnly, async (req, res) => {
  try {
    const [orders, cleaners, extras, cleaner_extras, settings, invoice_tracking] = await Promise.all([
      pool.query('SELECT id, order_num, cleaner_id, weight, service_type, pickup_date, bag_color, extras, notes, staff_name, price_adjustment, customer_address, customer_apt, created_at FROM orders WHERE deleted_at IS NULL ORDER BY pickup_date DESC LIMIT 20000'),
      pool.query('SELECT * FROM cleaners ORDER BY name'),
      pool.query('SELECT * FROM extras ORDER BY name'),
      pool.query('SELECT * FROM cleaner_extras'),
      pool.query('SELECT * FROM settings'),
      pool.query('SELECT * FROM invoice_tracking ORDER BY week_start DESC')
    ]);
    res.json({
      orders: orders.rows,
      cleaners: cleaners.rows,
      extras: extras.rows,
      cleaner_extras: cleaner_extras.rows,
      settings: settings.rows,
      invoice_tracking: invoice_tracking.rows
    });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Auto-delete old orders (90 days)
// Orders are purged after this many days. The drift check MUST use the same number:
// a week that straddles the cliff has some of its days already deleted, so recomputing
// it from the surviving orders yields a number that is too low through no fault of the
// invoice. See the guard in /invoice-tracking/drift.
const ORDER_RETENTION_DAYS = 90;

async function cleanupOldOrders() {
  try {
    const result = await pool.query("DELETE FROM orders WHERE pickup_date < CURRENT_DATE - INTERVAL '1 day' * $1", [ORDER_RETENTION_DAYS]);
    if (result.rowCount > 0) console.log('Cleaned up', result.rowCount, 'old orders');
  } catch (err) {
    console.error('Cleanup error:', err);
  }
}

// === Mount Schedule Routes (Driver Scheduling & Pay) ===
app.use('/api', scheduleRoutes(pool, authenticate, adminOnly));

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString() });
});

// Serve frontend for all non-API routes
// Serve onboarding page at /onboard
app.get('/onboard', (req, res) => { res.sendFile(path.join(__dirname, 'public', 'onboard.html')); });
// Serve pay statement generator at /paystub
app.get('/paystub', (req, res) => { res.sendFile(path.join(__dirname, 'public', 'paystub.html')); });

// Driver onboarding - public form submission (no auth required)
app.post('/api/driver-apply', async (req, res) => {
  const { full_name, dob, address, ssn, dl_number, dl_expiration, photo_id, ssn_card_photo, bank_name, routing_number, account_number, account_type, zelle_info, notes, rules_acknowledged } = req.body;
  if (!full_name) return res.status(400).json({ error: 'Name is required' });
  if (!rules_acknowledged) return res.status(400).json({ error: 'You must acknowledge the driver rules' });
  try {
    await pool.query(
      `INSERT INTO driver_applications (full_name, dob, address, ssn_encrypted, dl_number, dl_expiration, photo_id, ssn_card_photo, bank_name, routing_number, account_number, account_type, zelle_info, notes)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
      [full_name, dob || null, address, ssn || null, dl_number, dl_expiration || null, photo_id || null, ssn_card_photo || null, bank_name, routing_number, account_number, account_type, zelle_info, notes]
    );
    res.json({ success: true });
  } catch (err) { console.error('Driver apply error:', err); res.status(500).json({ error: 'Server error' }); }
});

// Driver onboarding - get rules (public)
app.get('/api/driver-rules', async (req, res) => {
  try {
    const result = await pool.query("SELECT value FROM settings WHERE key = 'driverRules'");
    if (result.rows.length === 0 || !result.rows[0].value || result.rows[0].value.trim().length < 10) {
      const defaultRules = '1. No speeding or reckless driving. First time is a WARNING. Second time will remove you from the schedule. Remember: the business number is on the van and individuals will call.\n\n2. Be very careful of bus and bike lane tickets. Buses take pictures of your license plate and will result in $60–$250 fine each time. ALL DRIVERS ARE RESPONSIBLE FOR PAYING TICKETS. I will check for tickets each week. First ticket is a warning. Second is your responsibility.\n\n3. Each stop requires a delivery AND a pickup. Follow the routes and do not deviate unless absolutely necessary.\n\n4. Any damage to the van is your liability. If you have driving insurance, you are required to report this to me for the record.\n\n5. Any criminal violations must be disclosed.\n\n6. There is a 48-hour rule for cancelling a pre-scheduled route. If you do not give this required notice then you will be charged a $50 cancellation fee.\n\n7. You must complete your entire day shift. Emergencies must be accompanied by acceptable proof of check-in at a hospital or care professional.';
      await pool.query("INSERT INTO settings (key, value) VALUES ('driverRules', $1) ON CONFLICT (key) DO UPDATE SET value = $1", [defaultRules]);
      return res.json({ rules: defaultRules });
    }
    res.json({ rules: result.rows[0].value });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Driver applications - admin list
app.get('/api/driver-applications', authenticate, adminOnly, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM driver_applications ORDER BY created_at DESC');
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Driver applications - admin delete
app.delete('/api/driver-applications/:id', authenticate, adminOnly, async (req, res) => {
  try {
    await pool.query('DELETE FROM driver_applications WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Driver rules - admin update
app.put('/api/driver-rules', authenticate, adminOnly, async (req, res) => {
  try {
    await pool.query("INSERT INTO settings (key, value) VALUES ('driverRules', $1) ON CONFLICT (key) DO UPDATE SET value = $1", [req.body.rules || '']);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// Staff names for paystub dropdown - from drivers (schedule tab)
app.get('/api/driver-names', async (req, res) => {
  try {
    const result = await pool.query("SELECT name FROM drivers WHERE status = 'active' ORDER BY name");
    res.json(result.rows.map(r => r.name));
  } catch (err) { console.error('Driver names error:', err); res.status(500).json({ error: 'Server error' }); }
});

// Payroll tax rates - public read (paystub page needs it without auth)
app.get('/api/payroll-taxes', async (req, res) => {
  try {
    const result = await pool.query("SELECT value FROM settings WHERE key = 'payrollTaxes'");
    if (result.rows.length > 0 && result.rows[0].value) {
      try {
        const parsed = JSON.parse(result.rows[0].value);
        return res.json({ taxes: parsed });
      } catch (parseErr) { console.error('Tax parse error:', parseErr); }
    }
    res.json({ taxes: null });
  } catch (err) { console.error('Get payroll taxes error:', err); res.status(500).json({ error: 'Server error' }); }
});

// Payroll tax rates - admin save
app.put('/api/payroll-taxes', authenticate, adminOnly, async (req, res) => {
  try {
    const json = JSON.stringify(req.body.taxes);
    console.log('Saving payroll taxes, length:', json.length);
    await pool.query("INSERT INTO settings (key, value) VALUES ('payrollTaxes', $1) ON CONFLICT (key) DO UPDATE SET value = $1", [json]);
    res.json({ success: true });
  } catch (err) { console.error('Save payroll taxes error:', err); res.status(500).json({ error: err.message }); }
});

// Driver document upload (base64)
app.post('/api/drivers/:id/documents', authenticate, adminOnly, async (req, res) => {
  const { name, type, data } = req.body;
  if (!data) return res.status(400).json({ error: 'No file data' });
  try {
    const driver = await pool.query('SELECT documents FROM drivers WHERE id = $1', [req.params.id]);
    if (driver.rows.length === 0) return res.status(404).json({ error: 'Driver not found' });
    const docs = driver.rows[0].documents || [];
    const doc = { id: Date.now().toString(), name: name || 'Document', type: type || 'file', uploaded: new Date().toISOString() };
    if (R2.enabled && /^data:image\//i.test(data)) {
      try { doc.url = await r2Upload(data, 'drivers/' + req.params.id); }
      catch (e) { r2Fail(e); doc.data = data; doc.fallback = true; }
    } else { doc.data = data; }
    docs.push(doc);
    await pool.query('UPDATE drivers SET documents = $1 WHERE id = $2', [JSON.stringify(docs), req.params.id]);
    res.json({ success: true, doc: { id: doc.id, name: doc.name, type: doc.type, uploaded: doc.uploaded } });
  } catch (err) { console.error('Doc upload error:', err); res.status(500).json({ error: err.message }); }
});

// Delete driver document
app.delete('/api/drivers/:id/documents/:docId', authenticate, adminOnly, async (req, res) => {
  try {
    const driver = await pool.query('SELECT documents FROM drivers WHERE id = $1', [req.params.id]);
    if (driver.rows.length === 0) return res.status(404).json({ error: 'Driver not found' });
    const docs = (driver.rows[0].documents || []).filter(d => d.id !== req.params.docId);
    await pool.query('UPDATE drivers SET documents = $1 WHERE id = $2', [JSON.stringify(docs), req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Get driver documents (without base64 data for listing)
app.get('/api/drivers/:id/documents', authenticate, async (req, res) => {
  try {
    const driver = await pool.query('SELECT documents FROM drivers WHERE id = $1', [req.params.id]);
    if (driver.rows.length === 0) return res.status(404).json({ error: 'Driver not found' });
    const docs = (driver.rows[0].documents || []).map(d => ({ id: d.id, name: d.name, type: d.type, uploaded: d.uploaded }));
    res.json(docs);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Get single document with data (for viewing/downloading)
app.get('/api/drivers/:id/documents/:docId', authenticate, async (req, res) => {
  try {
    const driver = await pool.query('SELECT documents FROM drivers WHERE id = $1', [req.params.id]);
    if (driver.rows.length === 0) return res.status(404).json({ error: 'Driver not found' });
    const doc = (driver.rows[0].documents || []).find(d => d.id === req.params.docId);
    if (!doc) return res.status(404).json({ error: 'Document not found' });
    res.json(doc);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Vehicle logs - submit (drivers can submit)
app.post('/api/vehicle-logs', authenticate, async (req, res) => {
  const { driver_name, log_type, mileage, gallons, cost, notes, photos, vehicle, gas_level_start, gas_level_end } = req.body;
  try {
    let storedPhotos = photos || [];
    let vehicleFallback = false;
    if (R2.enabled && storedPhotos.length > 0) {
      storedPhotos = await Promise.all(storedPhotos.map(async function(p) {
        if (!p || !p.data) return p;
        try { return { name: p.name || 'photo', type: p.type || '', url: await r2Upload(p.data, 'vehicle') }; }
        catch (e) { r2Fail(e); vehicleFallback = true; return p; }
      }));
    }
    const result = await pool.query(
      'INSERT INTO vehicle_logs (driver_name, log_type, mileage, gallons, cost, notes, photos, vehicle, gas_level_start, gas_level_end) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *',
      [driver_name || req.user.username, log_type, mileage || null, gallons || null, cost || null, notes, JSON.stringify(storedPhotos), vehicle || null, gas_level_start || null, gas_level_end || null]
    );
    res.json({ ...result.rows[0], warning: vehicleFallback ? 'Cloud storage unavailable - photos saved to database instead. Tell your admin.' : undefined });
  } catch (err) { console.error('Vehicle log error:', err); res.status(500).json({ error: err.message }); }
});

// Vehicle logs - list (with date filter)
app.get('/api/vehicle-logs', authenticate, async (req, res) => {
  const { start_date, end_date, log_type, driver_name } = req.query;
  try {
    let query = 'SELECT id, driver_name, log_type, mileage, gallons, cost, notes, vehicle, gas_level_start, gas_level_end, checklist, has_issues, issues, resolved, resolved_by, resolved_date, admin_notes, created_at, COALESCE(jsonb_array_length(photos),0) AS photo_count FROM vehicle_logs WHERE 1=1';
    const params = [];
    if (start_date) { params.push(start_date); query += ' AND created_at >= $' + params.length; }
    if (end_date) { params.push(end_date + 'T23:59:59'); query += ' AND created_at <= $' + params.length; }
    if (log_type) { params.push(log_type); query += ' AND log_type = $' + params.length; }
    if (driver_name) { params.push(driver_name); query += ' AND driver_name = $' + params.length; }
    query += ' ORDER BY created_at DESC LIMIT 200';
    const result = await pool.query(query, params);
    // Strip photo data from list view (send only metadata)
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Vehicle log - get single with full photo data
// Vehicle log - fleet summary (admin only)
app.get('/api/vehicle-logs/summary', authenticate, async (req, res) => {
  try {
    const byDriver = await pool.query(
      "SELECT driver_name, vehicle, COUNT(*) as total_logs, COUNT(CASE WHEN log_type='gas' THEN 1 END) as gas_logs, COUNT(CASE WHEN has_issues THEN 1 END) as issue_count, SUM(COALESCE(cost,0)) as total_fuel_cost, MAX(mileage) as last_mileage, MIN(mileage) as first_mileage FROM vehicle_logs GROUP BY driver_name, vehicle ORDER BY driver_name"
    );
    const openIssues = await pool.query(
      "SELECT id, driver_name, log_type, mileage, vehicle, notes, issues, admin_notes, created_at FROM vehicle_logs WHERE has_issues = true AND resolved = false ORDER BY created_at DESC LIMIT 50"
    );
    res.json({ byDriver: byDriver.rows, openIssues: openIssues.rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});


app.get('/api/vehicle-logs/:id', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM vehicle_logs WHERE id = $1', [req.params.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Not found' });
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Vehicle log - edit (admin only)
app.put('/api/vehicle-logs/:id', authenticate, adminOnly, async (req, res) => {
  const { driver_name, log_type, mileage, gallons, cost, notes, vehicle, gas_level_start, gas_level_end, issues, admin_notes } = req.body;
  try {
    const result = await pool.query(
      `UPDATE vehicle_logs SET driver_name=COALESCE($1,driver_name), log_type=COALESCE($2,log_type), mileage=$3, gallons=$4, cost=$5,
       notes=$6, vehicle=$7, gas_level_start=$8, gas_level_end=$9, issues=$10, admin_notes=$11 WHERE id=$12 RETURNING *`,
      [driver_name, log_type, mileage || null, gallons || null, cost || null, notes, vehicle, gas_level_start || null, gas_level_end || null, issues, admin_notes, req.params.id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Not found' });
    res.json(result.rows[0]);
  } catch (err) { console.error('Edit log error:', err); res.status(500).json({ error: err.message }); }
});

// Vehicle log - resolve issue (admin only)
app.put('/api/vehicle-logs/:id/resolve', authenticate, adminOnly, async (req, res) => {
  try {
    const result = await pool.query(
      'UPDATE vehicle_logs SET resolved = true, resolved_by = $1, resolved_date = CURRENT_TIMESTAMP WHERE id = $2 RETURNING *',
      [req.user.username, req.params.id]
    );
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Vehicle log - delete (admin only)
app.delete('/api/vehicle-logs/:id', authenticate, adminOnly, async (req, res) => {
  try {
    await pool.query('DELETE FROM vehicle_logs WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Get driver routes config
app.get('/api/driver-routes', authenticate, async (req, res) => {
  try {
    const result = await pool.query("SELECT value FROM settings WHERE key = 'driverRoutes'");
    if (result.rows.length > 0 && result.rows[0].value) {
      return res.json(JSON.parse(result.rows[0].value));
    }
    res.json(null);
  } catch (err) { res.json(null); }
});

// Save driver routes config (admin only)
app.post('/api/driver-routes', authenticate, adminOnly, async (req, res) => {
  try {
    await pool.query(
      "INSERT INTO settings (key, value) VALUES ('driverRoutes', $1) ON CONFLICT (key) DO UPDATE SET value = $1",
      [JSON.stringify(req.body)]
    );
    res.json({ success: true });
  } catch (err) { console.error('Save routes error:', err); res.status(500).json({ error: err.message }); }
});

// Scan a ticket photo and extract order details
const COLOR_OPTIONS=['Army','Beige','Black','Blue','Brown','Cream','Flowers','Fresh Direct','Green','Grey','Ikea','Indigo','Maroon','Marshalls','Orange','Other','Pink','Plastic','Purple','Rainbow','Red','Shopping bag','Tan','Teal','Violet','White','Yellow'];

app.post('/api/scan-ticket', authenticate, async (req, res) => {
  const { image } = req.body;
  if (!image) return res.status(400).json({ error: 'No image provided' });
  if (!process.env.ANTHROPIC_API_KEY) return res.status(503).json({ error: 'Ticket scanning is not configured. Add ANTHROPIC_API_KEY in Render environment settings.' });
  try {
    const cleanersRes = await pool.query('SELECT id, name, ticket_format FROM cleaners ORDER BY name');
    const cleanerList = cleanersRes.rows.map(c => c.name + (c.ticket_format ? ' [' + c.ticket_format + ']' : '')).join('\n');

    const base64 = image.replace(/^data:image\/\w+;base64,/, '');
    const mediaType = (image.match(/^data:(image\/\w+);base64,/) || [null, 'image/jpeg'])[1];

    const colorList = COLOR_OPTIONS.join(', ');
    const prompt = 'You are reading a dry cleaner ticket photo for a laundry pickup service. The ticket is usually pinned to or resting on a laundry bag.\n\n' +
      'Extract these fields and return ONLY raw JSON, no markdown fences, no commentary:\n' +
      '{"cleaner":"<name>","order_num":"<4 digits>","weight":<number>,"bag_color":"<color>","bag_color_confidence":"high|medium|low","confidence":"high|medium|low"}\n\n' +
      'RULES:\n' +
      '1. cleaner: The shop name printed on the ticket. Match it to the CLOSEST entry from this list of known clients and return that exact list name. If the ticket shows a street address that distinguishes locations of the same brand, use it to pick the right entry.\n' +
      'KNOWN CLIENTS:\n' + cleanerList + '\n\n' +
      '2. order_num: Find the ticket/invoice number. It often prints with a dash such as 514-686. Remove any dash or space, then return ONLY THE LAST 4 DIGITS. Example: 514-686 becomes 4686. Example: 8809 becomes 8809.\n\n' +
      '3. weight: The pounds for this bag. Usually printed near text like "lbs" or "WASH", for example "1 -11 lbs." means 11. Return just the number. If no weight is printed, return 0.\n\n' +
      '4. bag_color: Look at the LAUNDRY BAG the ticket is attached to or sitting on - NOT the ticket paper itself, and NOT the background. Report the dominant color of the bag fabric or its drawstring/ties. Return the closest match from this exact list: ' + colorList + '. ' +
      'If the bag shows a store logo, prefer that brand name if it is in the list (Ikea, Marshalls, Fresh Direct). If it is a clear or translucent plastic bag use "Plastic". If no bag is visible in the photo, return empty string and set bag_color_confidence to "low".\n\n' +
      '5. bag_color_confidence: "high" if the bag is clearly visible and the color is unambiguous, "medium" if partially visible or between two shades, "low" if barely visible or not visible.\n\n' +
      '6. confidence: overall read quality for the TICKET fields (cleaner, order_num, weight). "high" if all clearly legible, "medium" if you inferred something, "low" if blurry or obscured.\n\n' +
      'If a field truly cannot be read, use empty string for text or 0 for weight, and set confidence to "low".';

    // Model is configurable in Settings; default to Sonnet 5
    let scanModel = 'claude-sonnet-5';
    try {
      const ms = await pool.query("SELECT value FROM settings WHERE key = 'scanModel'");
      if (ms.rows.length > 0 && ms.rows[0].value) scanModel = ms.rows[0].value;
    } catch (e) {}

    // Fail fast rather than holding the request (and its base64 image) in memory until
    // the host kills it at its own timeout, which returns an HTML gateway page.
    const scanAbort = new AbortController();
    const scanTimer = setTimeout(() => scanAbort.abort(), 45000);
    let anthropicRes;
    try {
      anthropicRes = await fetch('https://api.anthropic.com/v1/messages', {
      signal: scanAbort.signal,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01'
      },
      body: JSON.stringify({
        model: scanModel,
        max_tokens: 300,
        messages: [{
          role: 'user',
          content: [
            { type: 'image', source: { type: 'base64', media_type: mediaType, data: base64 } },
            { type: 'text', text: prompt }
          ]
        }]
      })
      });
    } catch (fetchErr) {
      clearTimeout(scanTimer);
      if (fetchErr && fetchErr.name === 'AbortError') {
        return res.status(504).json({ error: 'Reading the ticket timed out. Enter it manually.', code: 'SCAN_TIMEOUT' });
      }
      return res.status(502).json({ error: 'Could not reach the ticket reader. Enter it manually.', code: 'SCAN_UNREACHABLE' });
    }
    clearTimeout(scanTimer);

    const data = await anthropicRes.json();
    if (data.error) return res.status(502).json({ error: data.error.message || 'Vision service error' });

    const text = (data.content || []).filter(b => b.type === 'text').map(b => b.text).join('').trim();
    const clean = text.replace(/```json/g, '').replace(/```/g, '').trim();
    let parsed;
    try { parsed = JSON.parse(clean); }
    catch (e) { return res.status(422).json({ error: 'Could not read ticket. Enter manually.', raw: clean.slice(0, 200) }); }

    // Resolve cleaner name to an id
    let cleanerId = null;
    if (parsed.cleaner) {
      const exact = cleanersRes.rows.find(c => c.name.toLowerCase() === String(parsed.cleaner).toLowerCase());
      if (exact) cleanerId = exact.id;
      else {
        const partial = cleanersRes.rows.find(c => c.name.toLowerCase().includes(String(parsed.cleaner).toLowerCase()) || String(parsed.cleaner).toLowerCase().includes(c.name.toLowerCase()));
        if (partial) cleanerId = partial.id;
      }
    }

    let num = String(parsed.order_num || '').replace(/\D/g, '');
    if (num.length > 4) num = num.slice(-4);

    res.json({
      cleaner_id: cleanerId,
      cleaner_name: parsed.cleaner || '',
      order_num: num,
      weight: parseFloat(parsed.weight) || 0,
      bag_color: (COLOR_OPTIONS.indexOf(parsed.bag_color) >= 0 ? parsed.bag_color : ''),
      bag_color_confidence: parsed.bag_color_confidence || 'low',
      confidence: parsed.confidence || 'medium',
      model: scanModel,
      usage: data.usage || null
    });
  } catch (err) {
    console.error('Scan ticket error:', err);
    res.status(500).json({ error: err.message });
  }
});

// All cleaner-specific extra prices in one call (replaces N sequential requests)
app.get('/api/cleaner-extras-all', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT cleaner_id, extra_id, custom_price FROM cleaner_extras');
    const map = {};
    for (const row of result.rows) {
      if (!map[row.cleaner_id]) map[row.cleaner_id] = {};
      map[row.cleaner_id][row.extra_id] = parseFloat(row.custom_price);
    }
    res.json(map);
  } catch (err) { console.error('cleaner-extras-all error:', err); res.status(500).json({ error: err.message }); }
});

// One-time migration: move base64 photos already in Postgres over to R2
app.post('/api/admin/migrate-photos-to-r2', authenticate, adminOnly, async (req, res) => {
  if (!R2.enabled) return res.status(503).json({ error: 'R2 is not configured' });
  const batch = Math.min(parseInt(req.body.batch) || 25, 100);
  let moved = 0, failed = 0, ordersDone = 0;
  try {
    const rows = await pool.query(
      `SELECT id, photos FROM orders
       WHERE photos IS NOT NULL AND jsonb_array_length(photos) > 0
         AND EXISTS (SELECT 1 FROM jsonb_array_elements(photos) e WHERE e ? 'data')
       ORDER BY id LIMIT $1`, [batch]);

    for (const row of rows.rows) {
      const updated = [];
      for (const p of (row.photos || [])) {
        if (p && p.data && !p.url) {
          try { updated.push({ label: p.label || '', uploaded_at: p.uploaded_at, uploaded_by: p.uploaded_by, url: await r2Upload(p.data, 'orders/' + row.id) }); moved++; }
          catch (e) { console.error('migrate fail order ' + row.id + ':', e.message); updated.push(p); failed++; }
        } else updated.push(p);
      }
      await pool.query('UPDATE orders SET photos = $1::jsonb WHERE id = $2', [JSON.stringify(updated), row.id]);
      ordersDone++;
    }

    const remaining = await pool.query(
      `SELECT COUNT(*)::int AS n FROM orders
       WHERE photos IS NOT NULL AND jsonb_array_length(photos) > 0
         AND EXISTS (SELECT 1 FROM jsonb_array_elements(photos) e WHERE e ? 'data')`);

    res.json({ ordersProcessed: ordersDone, photosMoved: moved, failed, ordersRemaining: remaining.rows[0].n });
  } catch (err) { console.error('Migration error:', err); res.status(500).json({ error: err.message }); }
});

// How much base64 is still sitting in the database
app.get('/api/admin/photo-storage-status', authenticate, adminOnly, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT
         (SELECT COUNT(*)::int FROM orders WHERE photos IS NOT NULL AND jsonb_array_length(photos) > 0
            AND EXISTS (SELECT 1 FROM jsonb_array_elements(photos) e WHERE e ? 'data')) AS orders_with_base64,
         (SELECT COUNT(*)::int FROM orders WHERE photos IS NOT NULL AND jsonb_array_length(photos) > 0
            AND EXISTS (SELECT 1 FROM jsonb_array_elements(photos) e WHERE e ? 'url')) AS orders_with_r2,
         pg_size_pretty(pg_database_size(current_database())) AS db_size`);
    res.json({ ...r.rows[0], r2Enabled: R2.enabled, bucket: R2.bucket || null, health: R2Health });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Verify R2 credentials actually work by writing and deleting a test object
app.post('/api/admin/test-r2', authenticate, adminOnly, async (req, res) => {
  if (!R2.enabled) {
    const missing = [];
    if (!R2.accountId) missing.push('R2_ACCOUNT_ID');
    if (!R2.accessKey) missing.push('R2_ACCESS_KEY_ID');
    if (!R2.secretKey) missing.push('R2_SECRET_ACCESS_KEY');
    if (!R2.bucket) missing.push('R2_BUCKET');
    if (!R2.publicUrl) missing.push('R2_PUBLIC_URL');
    return res.json({ ok: false, error: 'Not configured. Missing in Render Environment: ' + missing.join(', ') });
  }
  const px = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
  try {
    const url = await r2Upload(px, 'healthcheck');
    let reachable = false, publicErr = null;
    try {
      const probe = await fetch(url, { method: 'GET' });
      reachable = probe.ok;
      if (!probe.ok) publicErr = 'Public URL returned ' + probe.status + '. Enable public access on the bucket.';
    } catch (e) { publicErr = 'Public URL unreachable: ' + e.message; }
    await r2Delete(url);
    res.json({ ok: true, uploaded: true, publicAccess: reachable, publicError: publicErr, bucket: R2.bucket });
  } catch (err) {
    r2Fail(err);
    res.json({ ok: false, error: err.message });
  }
});

app.get('*', (req, res) => {
  if (req.path.startsWith('/api')) {
    return res.status(404).json({ error: 'API endpoint not found' });
  }
  const indexPath = path.join(__dirname, 'public', 'index.html');
  res.sendFile(indexPath, (err) => {
    if (err) {
      res.status(200).send('Webster Orders - Backend running. Deploy index.html to public/ folder.');
    }
  });
});

// ---------------------------------------------------------------------------
// GLOBAL ERROR HANDLER - must be registered last, after every route.
//
// Without this, Express answers a rejected upload (body over the json limit) with
// an HTML error page. The browser then tries to read that as JSON, throws a parse
// error, and the real cause - "your photo was too big" - never reaches the user.
// What they saw instead was the app appearing to throw them out.
//
// Everything from here returns JSON with a usable message.
// ---------------------------------------------------------------------------
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  if (err && (err.type === 'entity.too.large' || err.status === 413)) {
    console.error('Payload too large on', req.method, req.originalUrl, '-', err.length || '?', 'bytes');
    return res.status(413).json({
      error: 'That photo is too large to upload. Take it again at a lower resolution, or pick a smaller file.',
      code: 'PAYLOAD_TOO_LARGE'
    });
  }
  if (err && (err.type === 'entity.parse.failed' || err instanceof SyntaxError)) {
    return res.status(400).json({ error: 'The request could not be read.', code: 'BAD_REQUEST' });
  }

  console.error('Unhandled error on', req.method, req.originalUrl, '-', err && err.message);
  res.status(err && err.status ? err.status : 500).json({
    error: (err && err.message) || 'Server error',
    code: 'SERVER_ERROR'
  });
});

// A crash here takes the whole process down. Render restarts it, and if JWT_SECRET
// is not set every signed-in user is thrown back to the login screen. Log loudly
// rather than dying silently.
process.on('unhandledRejection', (reason) => {
  console.error('UNHANDLED REJECTION:', reason && (reason.stack || reason.message || reason));
});
process.on('uncaughtException', (err) => {
  console.error('UNCAUGHT EXCEPTION:', err && (err.stack || err.message || err));
});

initDB().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
    if (!process.env.JWT_SECRET) {
      console.warn('=============================================================');
      console.warn(' JWT_SECRET IS NOT SET IN THE ENVIRONMENT.');
      console.warn(' Every restart of this server will sign out every user.');
      console.warn(' Set JWT_SECRET in Render -> Environment to fix this.');
      console.warn('=============================================================');
    }
    cleanupOldOrders();
    cleanupOldPhotos();
    cleanupOrderHistory();
    setInterval(cleanupOldOrders, 24 * 60 * 60 * 1000);
    setInterval(cleanupOldPhotos, 24 * 60 * 60 * 1000);
    setInterval(cleanupOrderHistory, 24 * 60 * 60 * 1000);
  });
});