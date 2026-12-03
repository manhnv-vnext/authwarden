const app = require('express')();
app.use('/billing', requireAuth);
app.get('/billing/invoices', listInvoices);
app.get('/internal/export', exportAll);
app.post('/login', login);
