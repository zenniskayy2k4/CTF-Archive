import './globals.css';

export const metadata = {
  title: 'Northstar Workspace',
  description: 'Operations workspace for modern teams.'
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
