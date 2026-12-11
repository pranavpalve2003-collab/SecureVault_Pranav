import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import SharePage from './components/SharePage.jsx';
import './styles.css';

// Share links look like  /s/<token>#<fragment>  — the fragment (the decryption secret) is
// never sent to any server by the browser.
const isShare = window.location.pathname.startsWith('/s/');

createRoot(document.getElementById('root')).render(
  <React.StrictMode>{isShare ? <SharePage /> : <App />}</React.StrictMode>
);
