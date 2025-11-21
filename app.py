from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from detector import WebsiteDetector, get_safety_precautions
import os
import logging

# Configure logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder='templates')
# Enable CORS for all routes
CORS(app)

detector = WebsiteDetector()


@app.route('/')
def index():
    """Serve the main web interface"""
    return render_template('index.html')


@app.route('/api/test', methods=['GET', 'POST'])
def test():
    """Test endpoint to verify server is working"""
    response = jsonify({'status': 'ok', 'message': 'Server is running', 'method': request.method})
    response.headers['Access-Control-Allow-Origin'] = '*'
    return response, 200


@app.route('/api/analyze', methods=['POST', 'OPTIONS'])
def analyze_url():
    """Analyze a URL for potential fraud/phishing"""
    logger.info(f"Request received: {request.method} {request.path} from {request.remote_addr}")
    logger.info(f"Request headers: {dict(request.headers)}")
    
    # Handle CORS preflight
    if request.method == 'OPTIONS':
        logger.info("Handling OPTIONS preflight request")
        response = jsonify({'status': 'ok'})
        response.headers['Access-Control-Allow-Origin'] = '*'
        response.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'
        response.headers['Access-Control-Allow-Methods'] = 'POST, OPTIONS'
        response.headers['Access-Control-Max-Age'] = '3600'
        return response, 200
    
    # Ensure this is a POST request
    if request.method != 'POST':
        logger.warning(f"Invalid method {request.method} for /api/analyze. Only POST allowed.")
        response = jsonify({'error': f'Method {request.method} not allowed. Use POST.'})
        response.headers['Access-Control-Allow-Origin'] = '*'
        return response, 405
    
    try:
        logger.info(f"Processing POST request")
        
        # Handle POST request - get JSON data
        url = None
        try:
            # First try to get JSON from request body
            if request.data:
                import json
                data = json.loads(request.data.decode('utf-8'))
                url = data.get('url', '').strip()
            
            # If no data yet, try get_json
            if not url:
                if request.is_json:
                    data = request.get_json() or {}
                    url = data.get('url', '').strip()
                else:
                    # Try form data
                    data = request.form.to_dict() if request.form else {}
                    url = data.get('url', '').strip()
                    
                    # Last resort: try to parse as JSON string
                    if not url and request.data:
                        try:
                            import json
                            data = json.loads(request.data.decode('utf-8'))
                            url = data.get('url', '').strip()
                        except:
                            pass
        except Exception as e:
            logger.error(f"Error parsing request data: {e}")
            logger.error(f"Request content type: {request.content_type}")
            logger.error(f"Request data: {request.data}")
            url = None
        
        logger.info(f"URL to analyze: {url}")
        
        if not url:
            logger.warning("No URL provided in request")
            response = jsonify({'error': 'URL is required'})
            response.headers['Access-Control-Allow-Origin'] = '*'
            return response, 400
        
        # Add protocol if missing
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        # Get API keys from environment or request
        api_keys = {
            'google_safe_browsing': os.getenv('GOOGLE_SAFE_BROWSING_API_KEY'),
            'virustotal': os.getenv('VIRUSTOTAL_API_KEY')
        }
        
        logger.info(f"Starting analysis for: {url}")
        
        # Perform comprehensive analysis
        results = detector.comprehensive_analysis(url, api_keys)
        
        logger.info(f"Analysis complete. Risk score: {results.get('overall_risk_score', 0)}")
        
        response = jsonify(results)
        response.headers['Access-Control-Allow-Origin'] = '*'
        response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        response.headers['Access-Control-Allow-Headers'] = 'Content-Type'
        return response, 200
        
    except Exception as e:
        logger.error(f"Error in analyze_url: {str(e)}", exc_info=True)
        error_response = jsonify({'error': str(e)})
        error_response.headers['Access-Control-Allow-Origin'] = '*'
        error_response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        error_response.headers['Access-Control-Allow-Headers'] = 'Content-Type'
        return error_response, 500


@app.route('/api/domain-analysis', methods=['POST'])
def domain_analysis():
    """Perform domain structure analysis only"""
    try:
        data = request.get_json()
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        results = detector.analyze_domain_structure(url)
        return jsonify(results), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/ssl-check', methods=['POST'])
def ssl_check():
    """Perform SSL certificate check only"""
    try:
        data = request.get_json()
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        results = detector.check_ssl_certificate(url)
        return jsonify(results), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/whois', methods=['POST'])
def whois_check():
    """Perform WHOIS analysis only"""
    try:
        data = request.get_json()
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        results = detector.check_whois(url)
        return jsonify(results), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/reputation', methods=['POST'])
def reputation_check():
    """Perform reputation/blacklist check only"""
    try:
        data = request.get_json()
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        api_keys = {
            'google_safe_browsing': os.getenv('GOOGLE_SAFE_BROWSING_API_KEY'),
            'virustotal': os.getenv('349d5ddb70a5aa40c71e03748f6b5f523fb6b5c3fd2012a7484961d0d386ab14')
        }
        
        results = detector.check_reputation(url, api_keys)
        return jsonify(results), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/content', methods=['POST'])
def content_check():
    """Perform content inspection only"""
    try:
        data = request.get_json()
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        results = detector.inspect_content(url)
        return jsonify(results), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/safety-precautions', methods=['GET'])
def safety_precautions():
    """Get safety precautions for investigating suspicious URLs"""
    precautions = get_safety_precautions()
    return jsonify({'precautions': precautions}), 200


if __name__ == '__main__':
    print("=" * 50)
    print("Fake Website Detection System")
    print("=" * 50)
    print(f"Server starting on http://0.0.0.0:5000")
    print(f"Access the application at: http://localhost:5000")
    print("=" * 50)
    app.run(debug=True, host='0.0.0.0', port=5000, use_reloader=False)

