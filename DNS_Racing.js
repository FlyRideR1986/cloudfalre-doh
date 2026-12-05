// =============================================
// Cloudflare Snippets - DoH Proxy + DNS Racing
// =============================================

// 原有单上游配置
const UPSTREAMS = {
  '/1111': 'https://cloudflare-dns.com/dns-query',
  '/8888': 'https://dns.google/dns-query',
  '/9999': 'https://dns.quad9.net/dns-query',
  '/cisco': 'https://doh.opendns.com/dns-query'
};

// /auto 并发查询的上游
const RACE_UPSTREAMS = [
  {
    name: 'Cloudflare',
    url: UPSTREAMS['/1111']
  },
  {
    name: 'Google',
    url: UPSTREAMS['/8888']
  }
];

// 竞速超时：2500ms
const RACE_TIMEOUT_MS = 2500;

// CORS
const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept',
  'Access-Control-Expose-Headers': 'X-DoH-Upstream',
  'Access-Control-Max-Age': '86400'
};

// 通用错误响应
function errorResponse(message, status) {
  return new Response(message, {
    status,
    headers: CORS_HEADERS
  });
}

// 构造上游请求
function queryUpstream(
  upstream,
  method,
  search,
  body,
  signal
) {
  const target = method === 'GET'
    ? upstream + search
    : upstream;

  const headers = new Headers({
    'Accept': 'application/dns-message'
  });

  if (method === 'POST') {
    headers.set(
      'Content-Type',
      'application/dns-message'
    );
  }

  return fetch(target, {
    method,
    headers,
    body: method === 'POST' ? body : undefined,
    redirect: 'manual',
    signal
  });
}

// 验证 DNS 响应
async function validateDNS(response) {

  // HTTP 状态
  if (!response.ok) {
    throw new Error(
      `Upstream HTTP ${response.status}`
    );
  }

  // Content-Type
  const contentType = response.headers
    .get('content-type')
    ?.split(';')[0]
    .trim()
    .toLowerCase();

  if (contentType !== 'application/dns-message') {
    throw new Error('Invalid DNS content type');
  }

  // 读取 DNS 二进制报文
  const buffer = await response.arrayBuffer();
  const data = new Uint8Array(buffer);

  // DNS header 最小 12 字节
  if (data.length < 12 || data.length > 65535) {
    throw new Error('Invalid DNS message length');
  }

  // QR 位必须为 1（Response）
  if ((data[2] & 0x80) === 0) {
    throw new Error('Not a DNS response');
  }

  // DNS RCODE（基础 4 bit）
  const rcode = data[3] & 0x0f;

  // 接受：
  // 0 = NOERROR
  // 3 = NXDOMAIN
  //
  // 拒绝：
  // 1 = FORMERR
  // 2 = SERVFAIL
  // 4 = NOTIMP
  // 5 = REFUSED
  // 其他错误
  if (rcode !== 0 && rcode !== 3) {
    throw new Error(
      `DNS error RCODE=${rcode}`
    );
  }

  return buffer;
}

// =============================================
// DNS Racing
// =============================================

async function raceDNS(method, search, body) {

  // 每个上游独立 AbortController
  const controllers = RACE_UPSTREAMS.map(
    () => new AbortController()
  );

  // 同时发起全部上游查询
  const tasks = RACE_UPSTREAMS.map(
    async (upstream, index) => {

      const response = await queryUpstream(
        upstream.url,
        method,
        search,
        body,
        controllers[index].signal
      );

      // 必须完成有效性验证才算成功
      const buffer = await validateDNS(response);

      return {
        index,
        name: upstream.name,
        buffer
      };
    }
  );

  // 超时取消所有未完成请求
  const timeout = setTimeout(() => {
    controllers.forEach(c => c.abort());
  }, RACE_TIMEOUT_MS);

  try {

    // Promise.any:
    // 返回第一个成功验证的结果
    // 单个上游失败不会导致整体失败
    const winner = await Promise.any(tasks);

    // 尽力取消其他上游
    controllers.forEach((controller, index) => {
      if (index !== winner.index) {
        controller.abort();
      }
    });

    return new Response(winner.buffer, {
      status: 200,
      headers: {
        ...CORS_HEADERS,
        'Content-Type': 'application/dns-message',
        'Cache-Control': 'no-store',
        'X-DoH-Upstream': winner.name
      }
    });

  } catch (error) {

    console.error(
      'All DoH racing upstreams failed:',
      error
    );

    return errorResponse(
      'All DoH upstreams failed',
      502
    );

  } finally {

    clearTimeout(timeout);
  }
}

// =============================================
// Main Handler
// =============================================

export default {

  async fetch(request) {

    const url = new URL(request.url);
    const path = url.pathname;

    const isRace = path === '/auto';
    const upstream = UPSTREAMS[path];

    // 路径检查
    if (!upstream && !isRace) {
      return errorResponse('Not Found', 404);
    }

    // CORS 预检
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: CORS_HEADERS
      });
    }

    // 方法检查
    if (
      request.method !== 'GET' &&
      request.method !== 'POST'
    ) {
      return new Response(
        'Method Not Allowed',
        {
          status: 405,
          headers: {
            ...CORS_HEADERS,
            'Allow': 'GET, POST, OPTIONS'
          }
        }
      );
    }

    // GET 必须带 dns 参数
    if (
      request.method === 'GET' &&
      !url.searchParams.has('dns')
    ) {
      return errorResponse(
        'Missing dns parameter',
        400
      );
    }

    // POST 类型检查
    if (request.method === 'POST') {

      const contentType = request.headers
        .get('content-type')
        ?.split(';')[0]
        .trim()
        .toLowerCase();

      if (contentType !== 'application/dns-message') {
        return errorResponse(
          'Unsupported Media Type',
          415
        );
      }
    }

    try {

      // =====================================
      // /auto：双上游竞速
      // =====================================

      if (isRace) {

        // POST Body 只能读取一次
        // 转为 ArrayBuffer 后可同时给两个上游
        const body = request.method === 'POST'
          ? await request.arrayBuffer()
          : undefined;

        return await raceDNS(
          request.method,
          url.search,
          body
        );
      }

      // =====================================
      // 原有单上游代理
      // =====================================

      const response = await queryUpstream(
        upstream,
        request.method,
        url.search,
        request.method === 'POST'
          ? request.body
          : undefined,
        undefined
      );

      // 保留上游响应 Content-Type / Cache-Control
      const responseHeaders = new Headers(
        CORS_HEADERS
      );

      const contentType = response.headers.get(
        'Content-Type'
      );

      const cacheControl = response.headers.get(
        'Cache-Control'
      );

      if (contentType) {
        responseHeaders.set(
          'Content-Type',
          contentType
        );
      }

      if (cacheControl) {
        responseHeaders.set(
          'Cache-Control',
          cacheControl
        );
      }

      // 返回原始 DNS 二进制响应
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: responseHeaders
      });

    } catch (error) {

      console.error(
        'DoH proxy error:',
        error
      );

      return errorResponse('Bad Gateway', 502);
    }
  }
};

我需要snippets版本，
// =============================================
// Cloudflare Snippets - DoH Proxy + DNS Racing
// =============================================

// 原有单上游配置
const UPSTREAMS = {
  '/1111': 'https://cloudflare-dns.com/dns-query',
  '/8888': 'https://dns.google/dns-query',
  '/9999': 'https://dns.quad9.net/dns-query',
  '/cisco': 'https://doh.opendns.com/dns-query'
};

// /auto 并发查询的上游
const RACE_UPSTREAMS = [
  {
    name: 'Cloudflare',
    url: UPSTREAMS['/1111']
  },
  {
    name: 'Google',
    url: UPSTREAMS['/8888']
  }
];

// 竞速超时：2500ms
const RACE_TIMEOUT_MS = 2500;

// CORS
const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept',
  'Access-Control-Expose-Headers': 'X-DoH-Upstream',
  'Access-Control-Max-Age': '86400'
};

// 通用错误响应
function errorResponse(message, status) {
  return new Response(message, {
    status,
    headers: CORS_HEADERS
  });
}

// 构造上游请求
function queryUpstream(
  upstream,
  method,
  search,
  body,
  signal
) {
  const target = method === 'GET'
    ? upstream + search
    : upstream;

  const headers = new Headers({
    'Accept': 'application/dns-message'
  });

  if (method === 'POST') {
    headers.set(
      'Content-Type',
      'application/dns-message'
    );
  }

  return fetch(target, {
    method,
    headers,
    body: method === 'POST' ? body : undefined,
    redirect: 'manual',
    signal
  });
}

// 验证 DNS 响应
async function validateDNS(response) {

  // HTTP 状态
  if (!response.ok) {
    throw new Error(
      `Upstream HTTP ${response.status}`
    );
  }

  // Content-Type
  const contentType = response.headers
    .get('content-type')
    ?.split(';')[0]
    .trim()
    .toLowerCase();

  if (contentType !== 'application/dns-message') {
    throw new Error('Invalid DNS content type');
  }

  // 读取 DNS 二进制报文
  const buffer = await response.arrayBuffer();
  const data = new Uint8Array(buffer);

  // DNS header 最小 12 字节
  if (data.length < 12 || data.length > 65535) {
    throw new Error('Invalid DNS message length');
  }

  // QR 位必须为 1（Response）
  if ((data[2] & 0x80) === 0) {
    throw new Error('Not a DNS response');
  }

  // DNS RCODE（基础 4 bit）
  const rcode = data[3] & 0x0f;

  // 接受：
  // 0 = NOERROR
  // 3 = NXDOMAIN
  //
  // 拒绝：
  // 1 = FORMERR
  // 2 = SERVFAIL
  // 4 = NOTIMP
  // 5 = REFUSED
  // 其他错误
  if (rcode !== 0 && rcode !== 3) {
    throw new Error(
      `DNS error RCODE=${rcode}`
    );
  }

  return buffer;
}

// =============================================
// DNS Racing
// =============================================

async function raceDNS(method, search, body) {

  // 每个上游独立 AbortController
  const controllers = RACE_UPSTREAMS.map(
    () => new AbortController()
  );

  // 同时发起全部上游查询
  const tasks = RACE_UPSTREAMS.map(
    async (upstream, index) => {

      const response = await queryUpstream(
        upstream.url,
        method,
        search,
        body,
        controllers[index].signal
      );

      // 必须完成有效性验证才算成功
      const buffer = await validateDNS(response);

      return {
        index,
        name: upstream.name,
        buffer
      };
    }
  );

  // 超时取消所有未完成请求
  const timeout = setTimeout(() => {
    controllers.forEach(c => c.abort());
  }, RACE_TIMEOUT_MS);

  try {

    // Promise.any:
    // 返回第一个成功验证的结果
    // 单个上游失败不会导致整体失败
    const winner = await Promise.any(tasks);

    // 尽力取消其他上游
    controllers.forEach((controller, index) => {
      if (index !== winner.index) {
        controller.abort();
      }
    });

    return new Response(winner.buffer, {
      status: 200,
      headers: {
        ...CORS_HEADERS,
        'Content-Type': 'application/dns-message',
        'Cache-Control': 'no-store',
        'X-DoH-Upstream': winner.name
      }
    });

  } catch (error) {

    console.error(
      'All DoH racing upstreams failed:',
      error
    );

    return errorResponse(
      'All DoH upstreams failed',
      502
    );

  } finally {

    clearTimeout(timeout);
  }
}

// =============================================
// Main Handler
// =============================================

export default {

  async fetch(request) {

    const url = new URL(request.url);
    const path = url.pathname;

    const isRace = path === '/auto';
    const upstream = UPSTREAMS[path];

    // 路径检查
    if (!upstream && !isRace) {
      return errorResponse('Not Found', 404);
    }

    // CORS 预检
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: CORS_HEADERS
      });
    }

    // 方法检查
    if (
      request.method !== 'GET' &&
      request.method !== 'POST'
    ) {
      return new Response(
        'Method Not Allowed',
        {
          status: 405,
          headers: {
            ...CORS_HEADERS,
            'Allow': 'GET, POST, OPTIONS'
          }
        }
      );
    }

    // GET 必须带 dns 参数
    if (
      request.method === 'GET' &&
      !url.searchParams.has('dns')
    ) {
      return errorResponse(
        'Missing dns parameter',
        400
      );
    }

    // POST 类型检查
    if (request.method === 'POST') {

      const contentType = request.headers
        .get('content-type')
        ?.split(';')[0]
        .trim()
        .toLowerCase();

      if (contentType !== 'application/dns-message') {
        return errorResponse(
          'Unsupported Media Type',
          415
        );
      }
    }

    try {

      // =====================================
      // /auto：双上游竞速
      // =====================================

      if (isRace) {

        // POST Body 只能读取一次
        // 转为 ArrayBuffer 后可同时给两个上游
        const body = request.method === 'POST'
          ? await request.arrayBuffer()
          : undefined;

        return await raceDNS(
          request.method,
          url.search,
          body
        );
      }

      // =====================================
      // 原有单上游代理
      // =====================================

      const response = await queryUpstream(
        upstream,
        request.method,
        url.search,
        request.method === 'POST'
          ? request.body
          : undefined,
        undefined
      );

      // 保留上游响应 Content-Type / Cache-Control
      const responseHeaders = new Headers(
        CORS_HEADERS
      );

      const contentType = response.headers.get(
        'Content-Type'
      );

      const cacheControl = response.headers.get(
        'Cache-Control'
      );

      if (contentType) {
        responseHeaders.set(
          'Content-Type',
          contentType
        );
      }

      if (cacheControl) {
        responseHeaders.set(
          'Cache-Control',
          cacheControl
        );
      }

      // 返回原始 DNS 二进制响应
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: responseHeaders
      });

    } catch (error) {

      console.error(
        'DoH proxy error:',
        error
      );

      return errorResponse('Bad Gateway', 502);
    }
  }
};
