import express, { Request, Response } from 'express';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { GoogleGenAI } from '@google/genai';

dotenv.config();

const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

type AccountRole = 'admin' | 'dusun' | 'rw' | 'rt';

interface IncomingAccount {
  id?: string;
  username?: string;
  namaLengkap?: string;
  role?: string;
  dusun?: string;
  rw?: string;
  rt?: string;
  passwordHash?: string;
  status?: string;
}

function isValidRole(val: unknown): val is AccountRole {
  return val === 'admin' || val === 'dusun' || val === 'rw' || val === 'rt';
}

function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasswordScrypt(password: string, storedHash: string): boolean {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  try {
    const keyBuf = Buffer.from(keyHex, 'hex');
    const derivedBuf = crypto.scryptSync(password, salt, keyBuf.length);
    if (keyBuf.length !== derivedBuf.length) return false;
    return crypto.timingSafeEqual(keyBuf, derivedBuf);
  } catch {
    return false;
  }
}

function signSessionToken(payload: Record<string, unknown>): string {
  const body = Buffer.from(
    JSON.stringify({ ...payload, exp: Date.now() + SESSION_TTL_MS })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');
  return `${body}.${sig}`;
}

function verifySessionToken(token: string): Record<string, unknown> | null {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expected = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');
  try {
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const parsed = JSON.parse(
      Buffer.from(body, 'base64url').toString('utf8')
    ) as Record<string, unknown>;
    if (typeof parsed.exp !== 'number' || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY belum dikonfigurasi pada server.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

function handleGeminiError(res: Response, err: unknown, fallbackMessage: string) {
  console.error('Gemini API error:', err);
  const message =
    err instanceof Error ? err.message : fallbackMessage;
  const upper = message.toUpperCase();

  if (upper.includes('API_KEY_INVALID') || upper.includes('GEMINI_API_KEY')) {
    return res.status(400).json({
      error:
        'Kunci API Gemini belum valid atau belum tersedia. Silakan periksa pengaturan Secrets.',
    });
  }
  if (upper.includes('PERMISSION_DENIED') || upper.includes('403')) {
    return res.status(403).json({
      error:
        'Akses layanan AI ditolak. Silakan periksa izin kunci API di panel Secrets.',
    });
  }
  if (upper.includes('RESOURCE_EXHAUSTED') || upper.includes('429')) {
    return res.status(429).json({
      error:
        'Batas penggunaan layanan AI sedang penuh. Silakan tunggu beberapa saat lalu coba kembali.',
    });
  }

  return res.status(500).json({
    error: `${fallbackMessage} (${message})`,
  });
}

const app = express();
app.use(express.json({ limit: '20mb' }));

// Health check
app.get('/api/health', (_req: Request, res: Response) => {
  res.json({ ok: true });
});

// Auth: Hash a user-chosen password with salted scrypt (never stores plaintext)
app.post('/api/auth/hash-password', (req: Request, res: Response) => {
  const { password } = req.body as { password?: string };
  if (typeof password !== 'string' || password.length < 6) {
    return res.status(400).json({
      error: 'Kata sandi minimal 6 karakter.',
    });
  }
  if (password.length > 128) {
    return res.status(400).json({
      error: 'Kata sandi terlalu panjang (maksimal 128 karakter).',
    });
  }
  const passwordHash = hashPasswordScrypt(password);
  return res.json({ passwordHash });
});

// Auth: Verify role account login credentials with constant-time comparison
app.post('/api/auth/login', (req: Request, res: Response) => {
  const { username, password, expectedRole, accounts } = req.body as {
    username?: string;
    password?: string;
    expectedRole?: string;
    accounts?: IncomingAccount[];
  };

  const cleanUsername = (username || '').trim().toLowerCase();
  if (!cleanUsername || typeof password !== 'string' || !password) {
    return res.status(400).json({
      error: 'Username dan kata sandi wajib diisi.',
    });
  }

  if (!Array.isArray(accounts) || accounts.length === 0) {
    return res.status(404).json({
      error: 'Belum ada akun terdaftar pada spreadsheet ini.',
    });
  }

  const matched = accounts.find(
    (acc) => (acc.username || '').trim().toLowerCase() === cleanUsername
  );

  if (!matched || !matched.passwordHash) {
    return res.status(401).json({
      error: 'Username atau kata sandi tidak sesuai.',
    });
  }

  if ((matched.status || 'Aktif').toLowerCase() !== 'aktif') {
    return res.status(403).json({
      error: 'Akun ini sedang dinonaktifkan oleh Admin Desa.',
    });
  }

  const validPassword = verifyPasswordScrypt(password, matched.passwordHash);
  if (!validPassword) {
    return res.status(401).json({
      error: 'Username atau kata sandi tidak sesuai.',
    });
  }

  const role: AccountRole = isValidRole(matched.role) ? matched.role : 'rt';
  if (expectedRole && isValidRole(expectedRole) && role !== expectedRole) {
    const roleNames: Record<AccountRole, string> = {
      admin: 'Admin',
      dusun: 'Dusun',
      rw: 'RW',
      rt: 'RT',
    };
    return res.status(403).json({
      error: `Akun ini terdaftar sebagai ${roleNames[role]}, bukan ${roleNames[expectedRole]}. Silakan pilih tab peran yang sesuai.`,
    });
  }

  const sessionData = {
    id: matched.id || '',
    username: (matched.username || '').trim(),
    namaLengkap: (matched.namaLengkap || matched.username || '').trim(),
    role,
    dusun: (matched.dusun || '').trim(),
    rw: (matched.rw || '').trim(),
    rt: (matched.rt || '').trim(),
  };

  const token = signSessionToken(sessionData);
  return res.json({
    token,
    session: sessionData,
  });
});

// Auth: Verify active session token
app.post('/api/auth/verify-session', (req: Request, res: Response) => {
  const authHeader = req.headers.authorization || '';
  const bearer = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7).trim()
    : '';
  const bodyToken = (req.body as { token?: string })?.token || '';
  const verified = verifySessionToken(bearer || bodyToken);
  if (!verified) {
    return res.status(401).json({ valid: false });
  }
  return res.json({ valid: true, session: verified });
});

// OCR Endpoint: Extract Indonesian KTP or Kartu Keluarga (KK) data from photo or PDF
app.post('/api/ocr/extract', async (req: Request, res: Response) => {
  try {
    const { fileBase64, imageBase64, mimeType, documentType } = req.body as {
      fileBase64?: string;
      imageBase64?: string;
      mimeType?: string;
      documentType?: 'ktp' | 'kk' | 'auto';
    };

    const rawInput =
      typeof fileBase64 === 'string' && fileBase64
        ? fileBase64
        : typeof imageBase64 === 'string'
        ? imageBase64
        : '';

    if (!rawInput) {
      return res.status(400).json({
        error:
          'File dokumen tidak ditemukan. Silakan unggah foto atau file PDF KTP/KK.',
      });
    }

    const dataUrlMimeMatch = rawInput.match(/^data:([^;]+);base64,/i);
    const detectedMime = (mimeType || dataUrlMimeMatch?.[1] || '').toLowerCase();
    const isPdf =
      detectedMime === 'application/pdf' ||
      detectedMime === 'application/x-pdf';
    const isImage = /^image\/(jpeg|jpg|png|webp|heic|heif)$/i.test(detectedMime);

    if (!isPdf && !isImage) {
      return res.status(400).json({
        error:
          'Format file tidak didukung. Harap unggah foto (JPG, PNG, WebP, HEIC) atau file PDF.',
      });
    }

    const safeMime = isPdf
      ? 'application/pdf'
      : detectedMime === 'image/jpg'
      ? 'image/jpeg'
      : detectedMime;

    const cleanedBase64 = rawInput.includes(',')
      ? rawInput.split(',')[1]
      : rawInput;

    if (!cleanedBase64 || cleanedBase64.length < 100) {
      return res.status(400).json({
        error:
          'Isi file tidak valid atau kosong. Silakan unggah ulang foto atau file PDF dokumen.',
      });
    }

    const modeHint =
      documentType === 'ktp'
        ? 'Dokumen adalah e-KTP Indonesia (jika PDF multi-halaman berisi beberapa KTP, ekstrak semua orang).'
        : documentType === 'kk'
        ? 'Dokumen adalah Kartu Keluarga (KK) Indonesia (ekstrak seluruh anggota keluarga yang terbaca di tabel KK).'
        : 'Deteksi otomatis apakah dokumen ini adalah e-KTP Indonesia, Kartu Keluarga/KK Indonesia, atau dokumen kependudukan lain berisi daftar penduduk.';

    const ai = getGeminiClient();

    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      system_instruction:
        'Anda adalah petugas ekstraksi data kependudukan Indonesia (Dukcapil/Desa) yang sangat teliti. Baca teks dari foto maupun file PDF (termasuk PDF multi-halaman atau hasil pindai) berisi e-KTP, Kartu Keluarga (KK), atau dokumen kependudukan Indonesia secara akurat tanpa mengarang data. Jika suatu field tidak terbaca atau tidak ada pada dokumen, isi dengan string kosong "". Normalisasi format tanggalLahir ke YYYY-MM-DD (misal 17-08-1990 menjadi 1990-08-17). Normalisasi jenisKelamin ke tepat "Laki-laki" atau "Perempuan". Normalisasi agama ke salah satu: "Islam", "Kristen", "Katolik", "Hindu", "Buddha", "Konghucu", atau "Kepercayaan Lainnya". Normalisasi statusPerkawinan ke salah satu: "Belum Kawin", "Kawin", "Cerai Hidup", atau "Cerai Mati". Normalisasi RT dan RW menjadi 3 digit jika berupa angka (misal "2" menjadi "002"). Untuk NIK dan No. KK ambil tepat digit angka tanpa spasi.',
      input: [
        isPdf
          ? {
              type: 'document',
              mime_type: 'application/pdf',
              data: cleanedBase64,
            }
          : {
              type: 'image',
              mime_type: safeMime,
              data: cleanedBase64,
            },
        {
          type: 'text',
          text: `${modeHint} Ekstrak seluruh field data penduduk yang terlihat pada semua halaman dokumen dan sertakan catatan singkat pada field catatan jika ada bagian yang buram, terpotong, atau kurang jelas.`,
        },
      ],
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            jenisDokumen: {
              type: 'string',
              description: 'KTP, KK, Daftar Penduduk, atau Dokumen Lainnya',
            },
            catatan: {
              type: 'string',
              description:
                'Catatan kualitas pembacaan foto/PDF atau peringatan bagian yang buram',
            },
            records: {
              type: 'array',
              description:
                'Daftar penduduk hasil ekstraksi (1 baris untuk 1 KTP, banyak baris untuk KK atau PDF multi-halaman)',
              items: {
                type: 'object',
                properties: {
                  nik: { type: 'string' },
                  noKK: { type: 'string' },
                  namaLengkap: { type: 'string' },
                  tempatLahir: { type: 'string' },
                  tanggalLahir: { type: 'string' },
                  jenisKelamin: { type: 'string' },
                  agama: { type: 'string' },
                  statusPerkawinan: { type: 'string' },
                  pendidikan: { type: 'string' },
                  pekerjaan: { type: 'string' },
                  hubunganKeluarga: { type: 'string' },
                  golonganDarah: { type: 'string' },
                  namaAyah: { type: 'string' },
                  namaIbu: { type: 'string' },
                  alamat: { type: 'string' },
                  rt: { type: 'string' },
                  rw: { type: 'string' },
                  dusun: { type: 'string' },
                  kewarganegaraan: { type: 'string' },
                },
                required: ['namaLengkap'],
              },
            },
          },
          required: ['jenisDokumen', 'records'],
        },
      },
      generation_config: {
        thinking_level: 'low',
      },
      store: false,
    });

    const rawText = interaction.output_text?.trim();
    if (!rawText) {
      return res.status(502).json({
        error: 'Layanan AI tidak mengembalikan hasil pembacaan dokumen.',
      });
    }

    const parsed = JSON.parse(rawText);
    return res.json(parsed);
  } catch (err) {
    return handleGeminiError(
      res,
      err,
      'Gagal membaca data dari dokumen (foto/PDF)'
    );
  }
});

// Village Correspondence Drafting Endpoint
app.post('/api/surat/draft', async (req: Request, res: Response) => {
  try {
    const {
      village,
      resident,
      jenisSurat,
      judulSurat,
      keperluan,
      detailTambahan,
    } = req.body as {
      village?: {
        namaDesa?: string;
        kecamatan?: string;
        kabupaten?: string;
      };
      resident?: {
        namaLengkap?: string;
        nik?: string;
        tempatLahir?: string;
        tanggalLahir?: string;
        jenisKelamin?: string;
        agama?: string;
        pekerjaan?: string;
        statusPerkawinan?: string;
        alamat?: string;
        rt?: string;
        rw?: string;
        dusun?: string;
      };
      jenisSurat?: string;
      judulSurat?: string;
      keperluan?: string;
      detailTambahan?: string;
    };

    if (!judulSurat || !resident?.namaLengkap) {
      return res.status(400).json({
        error: 'Jenis surat dan data penduduk harus dipilih terlebih dahulu.',
      });
    }

    const ai = getGeminiClient();

    const prompt = [
      `Susun isi resmi surat administrasi desa Indonesia dengan data berikut:`,
      `Desa: ${village?.namaDesa || 'Desa'}, Kecamatan: ${village?.kecamatan || '-'}, Kabupaten: ${village?.kabupaten || '-'}`,
      `Jenis Surat: ${judulSurat} (${jenisSurat || 'Keterangan'})`,
      `Nama Warga: ${resident.namaLengkap}`,
      `NIK: ${resident.nik || '-'}`,
      `TTL: ${resident.tempatLahir || '-'}, ${resident.tanggalLahir || '-'}`,
      `Jenis Kelamin: ${resident.jenisKelamin || '-'}`,
      `Agama: ${resident.agama || '-'}`,
      `Status Perkawinan: ${resident.statusPerkawinan || '-'}`,
      `Pekerjaan: ${resident.pekerjaan || '-'}`,
      `Alamat: ${resident.alamat || '-'} RT ${resident.rt || '-'} / RW ${resident.rw || '-'} Dusun ${resident.dusun || '-'}`,
      `Keperluan: ${keperluan || 'Administrasi'}`,
      `Keterangan/Detail Tambahan: ${detailTambahan || '-'}`,
    ].join('\n');

    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      system_instruction:
        'Anda adalah Sekretaris Desa berpengalaman di Indonesia yang menyusun tata naskah dinas resmi pemerintah desa (Bahasa Indonesia baku, sopan, lugas, dan sesuai kaidah surat keterangan desa). Hasilkan JSON berisi paragrafPembuka (kalimat pembuka singkat sebelum daftar biodata warga), isiTambahan (2-3 kalimat substansi keterangan sesuai jenis surat & keperluan tanpa mengulang daftar biodata warga secara mentah), dan paragrafPenutup (kalimat penutup resmi yang menyatakan surat dibuat untuk dipergunakan sebagaimana mestinya). Jangan sertakan Kop Surat atau blok tanda tangan karena sudah dibuat oleh template.',
      input: prompt,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            paragrafPembuka: { type: 'string' },
            isiTambahan: { type: 'string' },
            paragrafPenutup: { type: 'string' },
          },
          required: ['paragrafPembuka', 'isiTambahan', 'paragrafPenutup'],
        },
      },
      generation_config: {
        thinking_level: 'low',
      },
      store: false,
    });

    const rawText = interaction.output_text?.trim();
    if (!rawText) {
      return res.status(502).json({
        error: 'Layanan AI tidak mengembalikan draf surat.',
      });
    }

    const parsed = JSON.parse(rawText);
    return res.json(parsed);
  } catch (err) {
    return handleGeminiError(res, err, 'Gagal menyusun draf surat otomatis');
  }
});

async function startServer() {
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('*', (_req: Request, res: Response) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server berjalan di http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Gagal menjalankan server:', err);
  process.exit(1);
});
