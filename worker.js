/**
 * Retell AI to n8n Secure Webhook Bridge
 * 
 * A Cloudflare Worker that securely forwards verified Retell AI webhooks to n8n workflows.
 * Features HMAC signature verification, replay attack protection, and n8n authentication.
 * 
 * See README.md for detailed setup and environment variable configuration.
 */

export default {
  async fetch(request, env, ctx) {
    try {
      // Only handle POST requests
      if (request.method !== 'POST') {
        return new Response('Method not allowed', { 
          status: 405,
          headers: { 'Allow': 'POST' }
        });
      }

      // Optional IP allowlist check
      if (env.ALLOWED_IPS) {
        const clientIP = request.headers.get('CF-Connecting-IP') || 
                        request.headers.get('X-Forwarded-For') || 
                        'unknown';
        const allowedIPs = env.ALLOWED_IPS.split(',').map(ip => ip.trim());
        
        if (!allowedIPs.includes(clientIP)) {
          console.error(`Rejected request from unauthorized IP: ${clientIP}`);
          return new Response('Forbidden', { status: 403 });
        }
      }

      // Get request data
      const body = await request.text();
      const signature = request.headers.get('X-Retell-Signature');
      
      // Validate required environment variables
      if (!env.RETELL_API_KEY) {
        console.error('RETELL_API_KEY environment variable not set');
        return new Response('Configuration error', { status: 500 });
      }
      
      if (!env.N8N_WEBHOOK_URL) {
        console.error('N8N_WEBHOOK_URL environment variable not set');
        return new Response('Configuration error', { status: 500 });
      }

      if (!signature) {
        console.error('Missing X-Retell-Signature header');
        return new Response('Unauthorized - Missing signature', { status: 401 });
      }

      // Verify Retell AI signature
      const replayWindowMinutes = parseInt(env.REPLAY_WINDOW_MINUTES || '5', 10);
      const isValid = await verifyRetellSignature(
        body, 
        signature, 
        env.RETELL_API_KEY,
        replayWindowMinutes
      );
      
      if (!isValid) {
        console.error('Invalid webhook signature - request rejected');
        return new Response('Unauthorized - Invalid signature', { status: 401 });
      }

      // Parse webhook data after successful verification
      const webhookData = JSON.parse(body);
      console.log(`✅ Verified webhook: ${webhookData.event} for call ${webhookData.call?.call_id}`);
      
      // Forward call analysis events to n8n
      if (webhookData.event === 'call_ended' || webhookData.event === 'call_analyzed') {
        const success = await forwardToN8n(
          webhookData, 
          env.N8N_WEBHOOK_URL, 
          env.N8N_AUTH_TOKEN
        );
        
        if (success) {
          console.log('✅ Successfully forwarded to n8n');
          return new Response('Processed successfully', { status: 200 });
        } else {
          console.error('❌ Failed to forward to n8n');
          return new Response('Processing failed', { status: 500 });
        }
      }
      
      // Acknowledge other events without processing
      console.log(`ℹ️  Event acknowledged: ${webhookData.event}`);
      return new Response('Event acknowledged', { status: 200 });
      
    } catch (error) {
      console.error('❌ Webhook processing error:', error.message);
      return new Response('Internal server error', { status: 500 });
    }
  },
};

/**
 * Verify Retell AI webhook signature using HMAC-SHA256
 * 
 * @param {string} body - Raw webhook body
 * @param {string} signature - X-Retell-Signature header value (format: "v=timestamp,d=hash")
 * @param {string} apiKey - Retell webhook API key
 * @param {number} replayWindowMinutes - Time window for replay protection
 * @returns {Promise<boolean>} True if signature is valid
 */
async function verifyRetellSignature(body, signature, apiKey, replayWindowMinutes = 5) {
  try {
    // Parse signature format: "v=timestamp,d=hash"
    const parts = signature.split(',');
    const timestampPart = parts.find(p => p.startsWith('v='));
    const hashPart = parts.find(p => p.startsWith('d='));
    
    if (!timestampPart || !hashPart) {
      console.error('Invalid signature format - missing timestamp or hash');
      return false;
    }
    
    const timestamp = timestampPart.split('=')[1];
    const expectedHash = hashPart.split('=')[1];
    
    if (!timestamp || !expectedHash) {
      console.error('Invalid signature format - empty timestamp or hash');
      return false;
    }
    
    // Validate timestamp to prevent replay attacks
    const replayWindowMs = replayWindowMinutes * 60 * 1000;
    const signatureTime = parseInt(timestamp, 10);
    const currentTime = Date.now();
    const timeDifference = Math.abs(currentTime - signatureTime);
    
    if (isNaN(signatureTime)) {
      console.error('Invalid timestamp in signature');
      return false;
    }
    
    if (timeDifference > replayWindowMs) {
      console.error(`Timestamp outside replay window: ${timeDifference}ms > ${replayWindowMs}ms`);
      return false;
    }
    
    // Create HMAC signature: HMAC-SHA256(timestamp + body, api_key)
    const payload = timestamp + body;
    const encoder = new TextEncoder();
    
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      encoder.encode(apiKey),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    
    const signatureBuffer = await crypto.subtle.sign(
      'HMAC', 
      cryptoKey, 
      encoder.encode(payload)
    );
    
    const computedHash = Array.from(new Uint8Array(signatureBuffer))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
    
    // Use constant-time comparison to prevent timing attacks
    const isValid = constantTimeEquals(expectedHash, computedHash);
    
    if (!isValid) {
      console.error('Signature verification failed');
      console.error(`Expected: ${expectedHash}`);
      console.error(`Computed: ${computedHash}`);
    }
    
    return isValid;
    
  } catch (error) {
    console.error('Error during signature verification:', error.message);
    return false;
  }
}

/**
 * Constant-time string comparison to prevent timing attacks
 * 
 * @param {string} a - First string
 * @param {string} b - Second string  
 * @returns {boolean} True if strings are equal
 */
function constantTimeEquals(a, b) {
  if (a.length !== b.length) {
    return false;
  }
  
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  
  return result === 0;
}

/**
 * Forward verified webhook data to n8n with authentication
 * 
 * @param {Object} data - Verified webhook data from Retell AI
 * @param {string} webhookUrl - n8n webhook URL
 * @param {string} authToken - n8n authentication token (optional)
 * @returns {Promise<boolean>} True if forwarding succeeded
 */
async function forwardToN8n(data, webhookUrl, authToken) {
  try {
    // Transform webhook data for n8n
    const payload = {
      timestamp: new Date().toISOString(),
      source: 'retell_ai',
      call_id: data.call?.call_id || data.call_id,
      event_type: data.event,
      call_data: data.call || data,
      metadata: {
        processed_by: 'cloudflare_worker',
        verified: true,
        version: '1.0.0'
      }
    };
    
    // Prepare headers
    const headers = {
      'Content-Type': 'application/json',
      'User-Agent': 'Retell-N8n-Bridge/1.0'
    };
    
    // Add authentication if token provided
    if (authToken) {
      headers['Authorization'] = `Bearer ${authToken}`;
    }
    
    // Forward to n8n
    const response = await fetch(webhookUrl, {
      method: 'POST',
      headers: headers,
      body: JSON.stringify(payload)
    });
    
    if (!response.ok) {
      console.error(`n8n responded with status ${response.status}: ${response.statusText}`);
      return false;
    }
    
    return true;
    
  } catch (error) {
    console.error('Error forwarding to n8n:', error.message);
    return false;
  }
}