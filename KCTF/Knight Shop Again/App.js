import React, { useState, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Link, Navigate, useNavigate } from 'react-router-dom';
import './App.css';
import { processTransaction } from './utils/vendor';

function App() {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch('/api/auth/me')
      .then(res => res.ok ? res.json() : null)
      .then(data => setUser(data))
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="loading">Loading...</div>;

  return (
    <Router>
      <div className="App">
        <Header user={user} setUser={setUser} />
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/login" element={user ? <Navigate to="/shop" /> : <Login setUser={setUser} />} />
          <Route path="/register" element={user ? <Navigate to="/shop" /> : <Register setUser={setUser} />} />
          <Route path="/shop" element={user ? <Shop user={user} /> : <Navigate to="/login" />} />
          <Route path="/cart" element={user ? <Cart user={user} setUser={setUser} /> : <Navigate to="/login" />} />
          <Route path="/orders" element={user ? <Orders /> : <Navigate to="/login" />} />
        </Routes>
      </div>
    </Router>
  );
}

function Header({ user, setUser }) {
  const navigate = useNavigate();

  const handleLogout = async () => {
    await fetch('/api/auth/logout', { method: 'POST' });
    setUser(null);
    navigate('/');
  };

  return (
    <header className="header">
      <div className="container">
        <Link to="/" className="logo">⚔️ Knight Shop</Link>
        <nav>
          {user ? (
            <>
              <Link to="/shop">Shop</Link>
              <Link to="/cart">Cart</Link>
              <Link to="/orders">Orders</Link>
              <span className="balance">${user.balance.toFixed(2)}</span>
              <button onClick={handleLogout} className="btn-secondary">Logout</button>
            </>
          ) : (
            <>
              <Link to="/login">Login</Link>
              <Link to="/register">Register</Link>
            </>
          )}
        </nav>
      </div>
    </header>
  );
}

function Home() {
  return (
    <div className="home">
      <div className="hero">
        <h1>Welcome to Knight Shop</h1>
        <p>Premium Medieval Equipment for Modern Knights</p>
        <Link to="/register" className="btn-primary">Get Started - $50 Bonus</Link>
      </div>
      <div className="features">
        <div className="feature">
          <h3>🛡️ Quality Gear</h3>
          <p>Authentic medieval equipment</p>
        </div>
        <div className="feature">
          <h3>💰 Sign-up Bonus</h3>
          <p>$50 credit for new members</p>
        </div>
        <div className="feature">
          <h3>🎁 Special Offers</h3>
          <p>Exclusive discounts available</p>
        </div>
      </div>
    </div>
  );
}

function Login({ setUser }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    
    const data = await res.json();
    
    if (res.ok) {
      setUser(data);
      navigate('/shop');
    } else {
      setError(data.error);
    }
  };

  return (
    <div className="auth-page">
      <form className="auth-form" onSubmit={handleSubmit}>
        <h2>Login</h2>
        {error && <div className="error">{error}</div>}
        <input type="text" placeholder="Username" value={username} onChange={e => setUsername(e.target.value)} required />
        <input type="password" placeholder="Password" value={password} onChange={e => setPassword(e.target.value)} required />
        <button type="submit" className="btn-primary">Login</button>
        <p>Don't have an account? <Link to="/register">Register</Link></p>
      </form>
    </div>
  );
}

function Register({ setUser }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    
    const res = await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    
    const data = await res.json();
    
    if (res.ok) {
      setUser(data);
      navigate('/shop');
    } else {
      setError(data.error);
    }
  };

  return (
    <div className="auth-page">
      <form className="auth-form" onSubmit={handleSubmit}>
        <h2>Register</h2>
        {error && <div className="error">{error}</div>}
        <input type="text" placeholder="Username (min 3 chars)" value={username} onChange={e => setUsername(e.target.value)} required />
        <input type="password" placeholder="Password (min 6 chars)" value={password} onChange={e => setPassword(e.target.value)} required />
        <button type="submit" className="btn-primary">Register</button>
        <p>Already have an account? <Link to="/login">Login</Link></p>
      </form>
    </div>
  );
}

function Shop({ user }) {
  const [products, setProducts] = useState([]);

  useEffect(() => {
    fetch('/api/products')
      .then(res => res.json())
      .then(setProducts);
  }, []);

  const addToCart = async (product) => {
    await fetch('/api/cart', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ productId: product.id, quantity: 1, price: product.price })
    });
    alert('Added to cart!');
  };

  return (
    <div className="shop">
      <div className="container">
        <h1>Our Products</h1>
        <div className="products-grid">
          {products.map(product => (
            <div key={product.id} className="product-card">
              <div className="product-image" style={{background: `linear-gradient(135deg, #667eea 0%, #764ba2 100%)`}}>
                <span className="product-icon">{product.id === 6 ? '⚔️' : product.id === 1 ? '🛡️' : product.id === 2 ? '⚔️' : product.id === 3 ? '🛡️' : product.id === 4 ? '🎖️' : '🏴'}</span>
              </div>
              <h3>{product.name}</h3>
              <p>{product.description}</p>
              <div className="product-footer">
                <span className="price">${product.price}</span>
                <button onClick={() => addToCart(product)} className="btn-primary">Add to Cart</button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function Cart({ user, setUser }) {
  const [cart, setCart] = useState([]);
  const [coupon, setCoupon] = useState('');
  const [discountCount, setDiscountCount] = useState(0);
  const [message, setMessage] = useState('');
  const navigate = useNavigate();

  useEffect(() => {
    loadCart();
  }, []);

  const loadCart = () => {
    fetch('/api/cart')
      .then(res => res.json())
      .then(setCart);
  };

  const removeItem = async (id) => {
    await fetch(`/api/cart/${id}`, { method: 'DELETE' });
    loadCart();
  };

  const total = cart.reduce((sum, item) => sum + (item.price * item.quantity), 0);
  const discountedTotal = total * Math.pow(0.75, discountCount);

  const handleCheckout = async () => {
    setMessage('');
    
    const res = await fetch('/api/checkout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ 
        discountCode: discountCount > 0 ? coupon : '',
        discountCount: discountCount 
      })
    });
    
    const data = await res.json();
    
    if (res.ok) {
      setUser({ ...user, balance: data.balance });
      setCart([]);
      setDiscountCount(0);
      
      if (data.flag) {
        setMessage(`🎉 Purchase successful! Your flag: ${data.flag}`);
      } else {
        setMessage('✅ Purchase successful!');
      }
      
      setTimeout(() => navigate('/orders'), 2000);
    } else {
      setMessage(`❌ ${data.error}`);
    }
  };

  const applyCoupon = () => {
    const result = processTransaction(coupon);
    if (result.valid) {
      setDiscountCount(prev => prev + 1);
      setMessage('✅ Coupon applied! 25% discount added.');
    } else {
      setMessage('❌ Invalid coupon code');
    }
  };

  return (
    <div className="cart-page">
      <div className="container">
        <h1>Shopping Cart</h1>
        {message && <div className={message.includes('❌') ? 'error' : 'success'}>{message}</div>}
        
        {cart.length === 0 ? (
          <p>Your cart is empty. <Link to="/shop">Continue shopping</Link></p>
        ) : (
          <>
            <div className="cart-items">
              {cart.map(item => (
                <div key={item.cart_id} className="cart-item">
                  <div>
                    <h3>{item.name}</h3>
                    <p>Quantity: {item.quantity}</p>
                  </div>
                  <div className="cart-item-right">
                    <span className="price">${(item.price * item.quantity).toFixed(2)}</span>
                    <button onClick={() => removeItem(item.cart_id)} className="btn-danger">Remove</button>
                  </div>
                </div>
              ))}
            </div>
            
            <div className="cart-summary">
              <div className="coupon-section">
                <input 
                  type="text" 
                  placeholder="Enter coupon code" 
                  value={coupon}
                  onChange={e => setCoupon(e.target.value)}
                />
                <button onClick={applyCoupon} className="btn-secondary">Apply</button>
              </div>
              
              <div className="total">
                {discountCount > 0 && (
                  <>
                    <p style={{textDecoration: 'line-through', color: '#999'}}>Original: ${total.toFixed(2)}</p>
                    <p style={{color: '#2ecc71', fontWeight: 'bold'}}>Discount: -${(total - discountedTotal).toFixed(2)}</p>
                  </>
                )}
                <h2>Total: ${discountedTotal.toFixed(2)}</h2>
                <p>Your balance: ${user.balance.toFixed(2)}</p>
              </div>
              
              <button onClick={handleCheckout} className="btn-primary btn-large">Checkout</button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function Orders() {
  const [orders, setOrders] = useState([]);

  useEffect(() => {
    fetch('/api/orders')
      .then(res => res.json())
      .then(setOrders);
  }, []);

  return (
    <div className="orders-page">
      <div className="container">
        <h1>Order History</h1>
        {orders.length === 0 ? (
          <p>No orders yet.</p>
        ) : (
          <div className="orders-list">
            {orders.map(order => (
              <div key={order.id} className="order-card">
                <div className="order-header">
                  <span>Order #{order.id}</span>
                  <span>{new Date(order.created_at).toLocaleDateString()}</span>
                </div>
                <div className="order-body">
                  <p>Total: ${parseFloat(order.total).toFixed(2)}</p>
                  <details>
                    <summary>View Items</summary>
                    <ul>
                      {JSON.parse(order.items).map((item, i) => (
                        <li key={i}>{item.name} x{item.quantity} - ${item.price}</li>
                      ))}
                    </ul>
                  </details>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

export default App;
