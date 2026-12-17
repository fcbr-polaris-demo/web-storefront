const { exec } = require('child_process');

// Exports the orders of a customer
module.exports = function exportOrders(req, res, db) {
  const customer = req.query.customer;
  db.query("SELECT * FROM orders WHERE customer = '" + customer + "'", (err, rows) => {
    exec('zip /tmp/export.zip /data/' + customer, () => {
      res.send('<h1>Export for ' + customer + '</h1>' + JSON.stringify(rows));
    });
  });
};