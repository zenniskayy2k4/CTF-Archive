const form = document.querySelector('#convert-form');
const result = document.querySelector('#result');
const captchaContainer = document.querySelector('#captcha-container');

let captchaEnabled = false;
let captchaWidgetId = null;

async function loadCaptcha() {
	const response = await fetch('/captcha-config');
	if (!response.ok) {
		return;
	}

	const config = await response.json();
	captchaEnabled = Boolean(config.enabled && config.siteKey);
	if (!captchaEnabled) {
		captchaContainer.hidden = true;
		return;
	}

	await new Promise((resolve, reject) => {
		window.onRecaptchaLoaded = resolve;
		const script = document.createElement('script');
		script.src =
			'https://www.google.com/recaptcha/api.js?onload=onRecaptchaLoaded&render=explicit';
		script.async = true;
		script.defer = true;
		script.onerror = reject;
		document.head.appendChild(script);
	});

	captchaWidgetId = grecaptcha.render(captchaContainer, {
		sitekey: config.siteKey
	});
}

form.addEventListener('submit', async event => {
	event.preventDefault();
	const body = new URLSearchParams(new FormData(form));
	const url = String(body.get('url') || '').trim();
	if (!/^https?:\/\//i.test(url)) {
		result.textContent = 'URL must start with http:// or https://';
		return;
	}

	if (captchaEnabled) {
		const token = grecaptcha.getResponse(captchaWidgetId);
		if (!token) {
			result.textContent = 'Please complete the captcha.';
			return;
		}
		body.set('g-recaptcha-response', token);
	}

	result.textContent = 'Converting...';
	const response = await fetch('/convert', {
		method: 'POST',
		body
	});

	if (!response.ok) {
		result.textContent = await response.text();
		if (captchaEnabled) {
			grecaptcha.reset(captchaWidgetId);
		}
		return;
	}

	const blob = await response.blob();
	const blobUrl = URL.createObjectURL(blob);
	const a = document.createElement('a');
	a.href = blobUrl;
	a.download = 'converted.pdf';
	a.click();
	URL.revokeObjectURL(blobUrl);
	result.textContent = 'Done. PDF downloaded.';
	if (captchaEnabled) {
		grecaptcha.reset(captchaWidgetId);
	}
});

loadCaptcha().catch(() => {
	result.textContent = 'Captcha failed to load. Please refresh and try again.';
});