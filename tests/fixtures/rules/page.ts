// Fixture for tests/test_rules.py, see app.js. Code of the page.
import { Component } from '@angular/core';

class Reviews {
  show (review) {
    // ruleid: nexus-xss-angular-trust
    this.html = this.sanitizer.bypassSecurityTrustHtml(review.text);
    // ok: nexus-xss-angular-trust
    this.icon = this.sanitizer.bypassSecurityTrustHtml('<b>!</b>');
    // ok: nexus-xss-angular-trust
    this.safe = this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(review.text));
    // ok: nexus-money-as-float
    this.total = parseFloat(sessionStorage.getItem('itemPrice'));
  }
}

const parts = [
  // ruleid: nexus-xss-react-html
  { __html: post.body },
  // ok: nexus-xss-react-html
  { __html: sanitizeHtml(post.body) },
  // ok: nexus-xss-react-html
  { __html: JSON.stringify(data) },
];

// ruleid: nexus-xss-dom
box.innerHTML = 'Results for ' + decodeURIComponent(location.search);
// ok: nexus-xss-dom
box.textContent = location.search;

app.get('/hello', (req, res) => {
  // ruleid: nexus-xss-reflected
  res.send(`<h1>Hello ${req.query.name}</h1>`);
  // ok: nexus-xss-reflected
  res.send(`<h1>Hello ${escapeHtml(req.query.name)}</h1>`);
  // ok: nexus-xss-reflected
  res.send(req.query.name);
});
