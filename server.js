require('dotenv').config();
const express = require('express'), mongoose = require('mongoose'), jwt = require('jsonwebtoken'), bcrypt = require('bcryptjs'), path = require('path');
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '12mb' }));
app.use(express.static(path.join(__dirname, 'public')));
const hits = {};
const limit = (n, ms) => (q, s, nx) => { const k = q.ip + q.path, t = Date.now(); hits[k] = (hits[k] || []).filter(x => t - x < ms); if (hits[k].length >= n) return s.status(429).json({ error: 'Too many attempts. Try again in a minute.' }); hits[k].push(t); nx(); };
app.use(['/api/login', '/api/register'], limit(10, 60000));

const { Schema, model } = mongoose, ref = n => ({ type: Schema.Types.ObjectId, ref: n }), TS = { timestamps: true };
const User = model('User', new Schema({ name: String, phone: { type: String, unique: true, sparse: true }, email: { type: String, unique: true, sparse: true }, pass: String, role: { type: String, default: 'user' }, seller: { type: String, default: 'none' }, banned: { type: Boolean, default: false }, kpayQR: String, wave: String, shop: { name: String, bio: String, logo: String, cover: String }, lastSeen: Date, favs: [ref('Product')] }, TS));
const Category = model('Category', new Schema({ name: { type: String, unique: true }, my: String, icon: { type: String, default: '' } }, TS));
// Tier pricing: [{qty: 10, price: 9500}] — buy 10+, pay 9500 per item. oldPrice removed.
const Product = model('Product', new Schema({ title: String, price: Number, tiers: [{ qty: Number, price: Number }], stock: { type: Number, default: 1 }, sold: { type: Number, default: 0 }, rating: { type: Number, default: 0 }, rcount: { type: Number, default: 0 }, desc: String, cat: { type: String, default: 'Others' }, images: [String], seller: ref('User') }, TS));
const Order = model('Order', new Schema({ buyer: ref('User'), seller: ref('User'), product: ref('Product'), qty: { type: Number, default: 1 }, total: Number, shot: String, name: String, phone: String, address: String, status: { type: String, default: 'pending' } }, TS));
const Review = model('Review', new Schema({ product: ref('Product'), seller: ref('User'), user: ref('User'), stars: Number, text: String }, TS));
const Msg = model('Msg', new Schema({ from: ref('User'), to: ref('User'), text: String, title: String, image: String, auto: Boolean, product: ref('Product') }, TS));
const Note = model('Note', new Schema({ user: ref('User'), title: String, text: String, kind: String, read: { type: Boolean, default: false } }, TS));
const Banner = model('Banner', new Schema({ image: String, text: { type: String, default: '' }, product: ref('Product') }, TS));
const Auto = model('Auto', new Schema({ keyword: String, reply: String, title: { type: String, default: '' } }, TS));
const Term = model('Term', new Schema({ text: String }, TS));

const h = f => (q, s) => f(q, s).catch(e => s.status(400).json({ error: e.code === 11000 ? 'Already exists' : e.message }));
const sign = u => jwt.sign({ id: u._id }, process.env.JWT_SECRET, { expiresIn: '30d' });
const pub = u => ({ id: u._id, name: u.name, phone: u.phone, email: u.email, role: u.role, seller: u.seller, kpayQR: u.kpayQR, wave: u.wave, shop: u.shop, favs: u.favs });
const normPhone = v => { v = String(v || '').replace(/[\s-]/g, ''); if (v.startsWith('+959')) v = '0' + v.slice(3); else if (v.startsWith('959')) v = '0' + v.slice(2); return v; };
const okPhone = v => /^09\d{7,9}$/.test(v);
const tPrice = (p, q) => { let u = p.price; for (const x of p.tiers || []) if (q >= x.qty && x.price > 0) u = x.price; return u; };
const auth = (...roles) => async (q, s, n) => {
  try {
    const u = await User.findById(jwt.verify((q.headers.authorization || '').slice(7), process.env.JWT_SECRET).id);
    if (!u || u.banned) throw 0;
    if (roles.length && !roles.includes(u.role)) return s.status(403).json({ error: 'Not allowed' });
    if (!u.lastSeen || Date.now() - u.lastSeen > 60000) User.updateOne({ _id: u._id }, { lastSeen: new Date() }).exec();
    q.u = u; n();
  } catch { s.status(401).json({ error: 'Please log in' }); }
};
const admin = () => User.findOne({ role: 'admin' });
const note = (user, text, title, kind) => Note.create({ user, text, title, kind });

// Images: ImgBB upload. Only admin may use Google Drive links (converted to direct links).
const imgbb = async b64 => {
  const f = new FormData(); f.append('image', b64.replace(/^data:.*?;base64,/, ''));
  const r = await (await fetch('https://api.imgbb.com/1/upload?key=' + process.env.IMGBB_KEY, { method: 'POST', body: f })).json();
  if (!r.success) throw Error('Image upload failed'); return r.data.url;
};
const drive = u => { const m = /\/d\/([\w-]+)|[?&]id=([\w-]+)/.exec(u || ''); return m && /drive\.google/.test(u) ? `https://lh3.googleusercontent.com/d/${m[1] || m[2]}` : u; };
const own = (u, who) => { if (who.role === 'admin') return drive(u); if (!/^https:\/\/i\.ibb\.co\//.test(u || '')) throw Error('Please upload an image file'); return u; };
app.post('/api/upload', auth(), h(async (q, s) => {
  if (q.body.link) { if (q.u.role !== 'admin') throw Error('Links are not allowed'); return s.json({ url: drive(q.body.link) }); }
  s.json({ url: await imgbb(q.body.data) });
}));

// Auth
app.get('/api/config', (q, s) => s.json({ google: process.env.GOOGLE_CLIENT_ID || '' }));
app.post('/api/register', h(async (q, s) => {
  const phone = normPhone(q.body.phone), { name, password } = q.body;
  if (!okPhone(phone)) throw Error('Enter a valid Myanmar phone number (e.g. 09967722855)');
  if (!password || password.length < 6) throw Error('Password must be 6+ characters');
  const u = await User.create({ name: name || phone, phone, pass: await bcrypt.hash(password, 10) });
  s.json({ token: sign(u), user: pub(u) });
}));
app.post('/api/login', h(async (q, s) => {
  const u = await User.findOne({ phone: normPhone(q.body.phone) });
  if (!u || !u.pass || !await bcrypt.compare(q.body.password || '', u.pass)) throw Error('Wrong phone number or password');
  if (u.banned) throw Error('This account is banned');
  s.json({ token: sign(u), user: pub(u) });
}));
app.post('/api/google', h(async (q, s) => {
  const g = await (await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(q.body.credential))).json();
  if (!process.env.GOOGLE_CLIENT_ID || g.aud !== process.env.GOOGLE_CLIENT_ID) throw Error('Google login failed');
  const u = await User.findOne({ email: g.email }) || await User.create({ name: g.name || g.email, email: g.email });
  if (u.banned) throw Error('This account is banned');
  s.json({ token: sign(u), user: pub(u) });
}));
app.get('/api/me', auth(), (q, s) => s.json(pub(q.u)));

// Terms & Conditions (admin edits, everyone reads)
app.get('/api/terms', h(async (q, s) => s.json({ text: (await Term.findOne())?.text || '' })));
app.put('/api/admin/terms', auth('admin'), h(async (q, s) => {
  await Term.findOneAndUpdate({}, { text: String(q.body.text || '').slice(0, 5000) }, { upsert: true, new: true });
  s.json({ ok: 1 });
}));

// Categories (admin can add more, with an image icon — no emojis)
app.get('/api/categories', h(async (q, s) => s.json(await Category.find().sort('createdAt'))));
app.post('/api/categories', auth('admin'), h(async (q, s) => {
  const { name, my, icon } = q.body; if (!name) throw Error('Name is required');
  s.json(await Category.create({ name: name.trim(), my: my || '', icon: /^http/.test(icon || '') ? drive(icon) : '' }));
}));
app.delete('/api/categories/:id', auth('admin'), h(async (q, s) => {
  const c = await Category.findById(q.params.id); if (!c || c.name === 'Others') throw Error('This category cannot be deleted');
  await Product.updateMany({ cat: c.name }, { cat: 'Others' }); await c.deleteOne(); s.json({ ok: 1 });
}));

// Products
const fields = b => ({
  title: b.title, price: +b.price, stock: Math.max(0, Math.floor(+b.stock || 0)), desc: b.desc,
  tiers: (b.tiers || []).map(x => ({ qty: Math.floor(+x.qty || 0), price: +x.price || 0 })).filter(x => x.qty > 1 && x.price > 0).sort((a, b2) => a.qty - b2.qty)
});
app.get('/api/products', h(async (q, s) => {
  const f = {}; if (q.query.q) f.title = new RegExp(q.query.q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
  if (q.query.cat) f.cat = q.query.cat;
  const sort = { new: '-createdAt', popular: '-sold -rating', low: 'price', high: '-price' }[q.query.sort] || '-createdAt';
  s.json(await Product.find(f).sort(sort).limit(200).populate('seller', 'name shop'));
}));
app.get('/api/products/:id', h(async (q, s) => s.json(await Product.findById(q.params.id).populate('seller', 'name shop'))));
app.get('/api/my/products', auth('seller'), h(async (q, s) => s.json(await Product.find({ seller: q.u._id }).sort('-createdAt'))));
app.post('/api/products', auth('seller'), h(async (q, s) => {
  const b = q.body; if (!b.title || !(+b.price > 0) || !b.images?.length) throw Error('Title, price and at least one image are required');
  const c = await Category.findOne({ name: b.cat });
  s.json(await Product.create({ ...fields(b), cat: c ? c.name : 'Others', images: b.images.map(u => own(u, q.u)), seller: q.u._id }));
}));
app.put('/api/products/:id', auth('seller'), h(async (q, s) => {
  const c = await Category.findOne({ name: q.body.cat });
  s.json(await Product.findOneAndUpdate({ _id: q.params.id, seller: q.u._id }, { ...fields(q.body), cat: c ? c.name : 'Others' }, { new: true }));
}));
app.delete('/api/products/:id', auth('seller', 'admin'), h(async (q, s) => {
  const p = await Product.findById(q.params.id);
  if (!p || (q.u.role !== 'admin' && !p.seller.equals(q.u._id))) throw Error('Not allowed');
  await p.deleteOne();
  if (q.u.role === 'admin') await note(p.seller, `Admin removed your post "${p.title}"`, 'Post removed', 'admin');
  s.json({ ok: 1 });
}));

// Reviews and shop pages
app.get('/api/products/:id/reviews', h(async (q, s) => s.json(await Review.find({ product: q.params.id }).sort('-createdAt').limit(20).populate('user', 'name'))));
app.post('/api/products/:id/review', auth(), h(async (q, s) => {
  const stars = Math.min(5, Math.max(0, Math.round(+q.body.stars || 0))); if (!stars) throw Error('Pick a star rating');
  const p = await Product.findById(q.params.id); if (!p) throw Error('Product not found');
  if (!await Order.exists({ buyer: q.u._id, product: p._id, status: { $ne: 'rejected' } })) throw Error('Only buyers can rate this product');
  await Review.findOneAndUpdate({ product: p._id, user: q.u._id }, { seller: p.seller, stars, text: String(q.body.text || '').slice(0, 300) }, { upsert: true });
  const [a] = await Review.aggregate([{ $match: { product: p._id } }, { $group: { _id: null, a: { $avg: '$stars' }, n: { $sum: 1 } } }]);
  p.rating = Math.round(a.a * 10) / 10; p.rcount = a.n; await p.save();
  await note(p.seller, `${q.u.name || 'A buyer'} rated "${p.title}" ${stars} stars`, 'New review', 'shop'); s.json({ rating: p.rating, rcount: p.rcount });
}));
app.get('/api/shop/:id', h(async (q, s) => {
  const u = await User.findOne({ _id: q.params.id, role: 'seller' }).select('name shop'); if (!u) throw Error('Shop not found');
  const ps = await Product.find({ seller: u._id }).sort('-createdAt');
  const sold = ps.reduce((a, p) => a + p.sold, 0), rn = ps.reduce((a, p) => a + p.rcount, 0), rs = ps.reduce((a, p) => a + p.rating * p.rcount, 0);
  s.json({ seller: u, products: ps, stats: { sold, rcount: rn, rating: rn ? Math.round(rs / rn * 10) / 10 : 0, items: ps.length } });
}));

// Favorites
app.post('/api/favs/:id', auth(), h(async (q, s) => {
  const i = q.u.favs.findIndex(x => x.equals(q.params.id));
  i < 0 ? q.u.favs.push(q.params.id) : q.u.favs.splice(i, 1);
  await q.u.save(); s.json(q.u.favs);
}));
app.get('/api/favs', auth(), h(async (q, s) => s.json(await Product.find({ _id: { $in: q.u.favs } }).populate('seller', 'name shop'))));

// Orders: stock is reserved atomically; tier pricing decides the unit price; the full order lands in the seller's inbox
app.post('/api/orders', auth(), h(async (q, s) => {
  const { product, shot, name, address } = q.body, phone = normPhone(q.body.phone), qty = Math.max(1, Math.floor(+q.body.qty || 1));
  if (!name || !address) throw Error('Name and address are required');
  if (!okPhone(phone)) throw Error('Enter a valid Myanmar phone number (e.g. 09967722855)');
  if (!/^https:\/\/i\.ibb\.co\//.test(shot || '')) throw Error('Add your payment screenshot');
  const p0 = await Product.findById(product); if (!p0) throw Error('Product not found');
  if (p0.seller.equals(q.u._id)) throw Error('You cannot buy your own product');
  const p = await Product.findOneAndUpdate({ _id: p0._id, stock: { $gte: qty } }, { $inc: { stock: -qty, sold: qty } }, { new: true });
  if (!p) throw Error('Not enough stock');
  const unit = tPrice(p, qty), total = unit * qty;
  const o = await Order.create({ buyer: q.u._id, seller: p.seller, product: p._id, qty, total, shot, name, phone, address });
  await Msg.create({ from: q.u._id, to: p.seller, product: p._id, image: shot, title: 'ငွေလွှဲပြီးပါပြီ', text: `ပစ္စည်း: ${p.title} × ${qty}\nတစ်ခုဈေး: ${unit} Ks\nကျသင့်ငွေ: ${total} Ks\nအမည်: ${name}\nဖုန်း: ${phone}\nလိပ်စာ: ${address}` });
  await note(p.seller, `${p.title} × ${qty} (${total} Ks)`, 'New order', 'order'); s.json(o);
}));
app.get('/api/orders', auth(), h(async (q, s) => s.json(await Order.find(q.query.as === 'seller' ? { seller: q.u._id } : { buyer: q.u._id }).sort('-createdAt').populate('product', 'title images').populate('buyer', 'name phone').populate('seller', 'name shop'))));
app.put('/api/orders/:id', auth('seller'), h(async (q, s) => {
  const st = q.body.status; if (!['confirmed', 'rejected'].includes(st)) throw Error('Bad status');
  const o = await Order.findOne({ _id: q.params.id, seller: q.u._id }); if (!o || o.status !== 'pending') throw Error('Order already handled');
  o.status = st; await o.save();
  if (st === 'rejected') await Product.updateOne({ _id: o.product }, { $inc: { stock: o.qty, sold: -o.qty } });
  await note(o.buyer, st === 'confirmed' ? 'Your order was confirmed' : 'Your order was rejected', 'Order update', 'order'); s.json(o);
}));

// Messages: buyer <-> seller, anyone -> admin ("admin" = support). Admin auto-reply rules answer support messages.
app.post('/api/msgs', auth(), h(async (q, s) => {
  const adm = await admin(), toAdmin = q.body.to === 'admin', to = toAdmin ? adm._id : q.body.to, text = String(q.body.text || '').slice(0, 1000);
  if (!text) throw Error('Empty message');
  const m = await Msg.create({ from: q.u._id, to, text, product: q.body.product });
  await note(to, text.slice(0, 80), q.u.shop?.name || q.u.name || q.u.phone, 'msg');
  if (toAdmin && !adm._id.equals(q.u._id)) {
    const rules = await Auto.find(), low = text.toLowerCase();
    let hit = rules.find(r => r.keyword !== '*' && low.includes(r.keyword.toLowerCase()));
    if (!hit && !await Msg.exists({ from: adm._id, to: q.u._id, createdAt: { $gt: new Date(Date.now() - 36e5) } })) hit = rules.find(r => r.keyword === '*');
    if (hit) await Msg.create({ from: adm._id, to: q.u._id, text: hit.reply, title: hit.title || undefined, auto: true });
  }
  s.json(m);
}));
// Public topics so the support chat can show the auto-reply titles as tappable choices
app.get('/api/topics', h(async (q, s) => s.json(await Auto.find({ title: { $ne: '' } }).select('title keyword -_id').sort('createdAt'))));
app.get('/api/msgs/:peer', auth(), h(async (q, s) => {
  const p = q.params.peer === 'admin' ? (await admin())._id : q.params.peer;
  s.json(await Msg.find({ $or: [{ from: q.u._id, to: p }, { from: p, to: q.u._id }] }).sort('createdAt'));
}));
app.get('/api/inbox', auth(), h(async (q, s) => {
  const ms = await Msg.find({ $or: [{ from: q.u._id }, { to: q.u._id }] }).sort('-createdAt').populate('from to', 'name phone shop role'), seen = {}, out = [];
  for (const m of ms) {
    if (!m.from || !m.to) continue;
    const p = m.from._id.equals(q.u._id) ? m.to : m.from;
    if (!seen[p._id]) { seen[p._id] = 1; out.push({ peer: { id: p._id, role: p.role, name: p.shop?.name || p.name || p.phone, logo: p.shop?.logo }, last: m.title || m.text, at: m.createdAt }); }
  }
  s.json(out);
}));

// Notifications
app.get('/api/notes', auth(), h(async (q, s) => s.json(await Note.find({ user: q.u._id }).sort('-createdAt').limit(30))));
app.post('/api/notes/read', auth(), h(async (q, s) => { await Note.updateMany({ user: q.u._id }, { read: true }); s.json({ ok: 1 }); }));

// Seller application, shop profile, payment info
app.post('/api/seller/apply', auth('user'), h(async (q, s) => { q.u.seller = 'pending'; await q.u.save(); s.json(pub(q.u)); }));
app.put('/api/seller/settings', auth('seller'), h(async (q, s) => {
  const b = q.body, u = q.u, sh = u.shop || {};
  if (b.wave != null) u.wave = String(b.wave).slice(0, 20);
  if (b.kpayQR) u.kpayQR = own(b.kpayQR, u);
  u.shop = { name: String(b.shopName ?? sh.name ?? '').slice(0, 40), bio: String(b.bio ?? sh.bio ?? '').slice(0, 200), logo: b.logo ? own(b.logo, u) : sh.logo, cover: b.cover ? own(b.cover, u) : sh.cover };
  await u.save(); s.json(pub(u));
}));
app.get('/api/seller/:id', auth(), h(async (q, s) => s.json(await User.findById(q.params.id).select('name shop kpayQR wave'))));

// Admin
app.get('/api/admin/users', auth('admin'), h(async (q, s) => s.json(await User.find({ role: { $ne: 'admin' } }).select('-pass').sort('-createdAt'))));
app.put('/api/admin/users/:id', auth('admin'), h(async (q, s) => {
  const a = q.body.action, u = await User.findOne({ _id: q.params.id, role: { $ne: 'admin' } });
  if (!u) throw Error('User not found');
  if (a === 'approve') { u.role = 'seller'; u.seller = 'approved'; }
  if (a === 'reject') u.seller = 'none';
  if (a === 'ban') u.banned = true;
  if (a === 'unban') u.banned = false;
  await u.save();
  if (a === 'approve' || a === 'reject') await note(u._id, a === 'approve' ? 'You are now a seller. Set up your shop and start posting!' : 'Your seller request was rejected', 'Seller request', 'admin');
  s.json({ ok: 1 });
}));
app.delete('/api/admin/users/:id', auth('admin'), h(async (q, s) => { await Product.deleteMany({ seller: q.params.id }); await User.deleteOne({ _id: q.params.id, role: { $ne: 'admin' } }); s.json({ ok: 1 }); }));
app.post('/api/admin/notify', auth('admin'), h(async (q, s) => {
  const { to, title, text } = q.body; if (!text) throw Error('Write a message first');
  const f = to === 'all' ? { role: { $ne: 'admin' } } : to === 'sellers' ? { role: 'seller' } : to === 'users' ? { role: 'user' } : { _id: to };
  const ids = (await User.find({ ...f, banned: false }).select('_id')).map(u => u._id);
  await Note.insertMany(ids.map(user => ({ user, title: title || 'Notice from admin', text, kind: 'admin' })));
  s.json({ sent: ids.length });
}));
app.get('/api/admin/stats', auth('admin'), h(async (q, s) => {
  const day = 864e5, now = Date.now(), since = new Date(now - 6 * day); since.setHours(0, 0, 0, 0);
  const [users, sellers, products, orders, active5, active24, us, os, cats] = await Promise.all([
    User.countDocuments({ role: { $ne: 'admin' } }), User.countDocuments({ role: 'seller' }), Product.countDocuments(), Order.countDocuments(),
    User.countDocuments({ lastSeen: { $gt: new Date(now - 5 * 60000) } }), User.countDocuments({ lastSeen: { $gt: new Date(now - day) } }),
    User.find({ createdAt: { $gte: since } }).select('createdAt'), Order.find({ createdAt: { $gte: since } }).select('createdAt'),
    Product.aggregate([{ $group: { _id: '$cat', n: { $sum: 1 } } }, { $sort: { n: -1 } }])]);
  const days = [...Array(7)].map((_, i) => new Date(since.getTime() + i * day).toISOString().slice(5, 10));
  const count = a => days.map(k => a.filter(x => x.createdAt.toISOString().slice(5, 10) === k).length);
  s.json({ users, sellers, products, orders, active5, active24, days, signups: count(us), orders7: count(os), cats });
}));
app.get('/api/admin/auto', auth('admin'), h(async (q, s) => s.json(await Auto.find().sort('createdAt'))));
app.post('/api/admin/auto', auth('admin'), h(async (q, s) => { if (!q.body.keyword || !q.body.reply) throw Error('Keyword and reply are required'); s.json(await Auto.create({ keyword: q.body.keyword.trim(), reply: q.body.reply, title: String(q.body.title || '').slice(0, 60) })); }));
app.delete('/api/admin/auto/:id', auth('admin'), h(async (q, s) => { await Auto.deleteOne({ _id: q.params.id }); s.json({ ok: 1 }); }));

// Banners (card with a white fade; seller on the left, admin promo text in the middle, Buy now on the right)
app.get('/api/banners', h(async (q, s) => s.json(await Banner.find().sort('-createdAt').populate({ path: 'product', select: 'title price tiers images seller', populate: { path: 'seller', select: 'name shop' } }))));
app.post('/api/banners', auth('admin'), h(async (q, s) => s.json(await Banner.create({ image: drive(q.body.image), text: String(q.body.text || '').slice(0, 90), product: q.body.product || undefined }))));
app.delete('/api/banners/:id', auth('admin'), h(async (q, s) => { await Banner.deleteOne({ _id: q.params.id }); s.json({ ok: 1 }); }));

const DEFAULT_CATS = [['Cosmetics', 'အလှကုန်'], ['Perfume', 'ရေမွှေး'], ['Shoes', 'ဖိနပ်'], ['Dresses', 'ဝတ်စုံ'], ['Bags', 'အိတ်'], ['Jewelry', 'လက်ဝတ်ရတနာ'], ['Watches', 'နာရီ'], ['Electronics', 'လျှပ်စစ်ပစ္စည်း'], ['Home', 'အိမ်သုံး'], ['Food', 'စားသောက်ကုန်'], ['Kids', 'ကလေးပစ္စည်း'], ['Books', 'စာအုပ်'], ['Sports', 'အားကစား'], ['Others', 'အခြား']];
mongoose.connect(process.env.MONGO_URI).then(async () => {
  if (!await User.findOne({ role: 'admin' })) await User.create({ name: 'Admin', phone: process.env.ADMIN_PHONE, pass: await bcrypt.hash(process.env.ADMIN_PASSWORD, 10), role: 'admin' });
  if (!await Category.countDocuments()) await Category.insertMany(DEFAULT_CATS.map(([name, my]) => ({ name, my, icon: '' })));
  await Product.updateMany({ stock: { $exists: false } }, { $set: { stock: 10, sold: 0, cat: 'Others' } });
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log('EZ plus running on http://localhost:' + port));
}).catch(e => console.error('MongoDB connection failed:', e.message));