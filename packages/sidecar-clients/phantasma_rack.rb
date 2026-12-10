# Phantasma sidecar client for Ruby (Rails, Sinatra, any Rack app).
#   # config/application.rb
#   require_relative "../lib/phantasma_rack"
#   config.middleware.insert_before 0, PhantasmaRack
# Fails open when the sidecar is unreachable.
require "net/http"
require "json"
require "uri"

class PhantasmaRack
  def initialize(app, url: ENV.fetch("PHANTASMA_URL", "http://127.0.0.1:7070"), token: ENV["PHANTASMA_TOKEN"].to_s)
    @app, @uri, @token = app, URI(url), token
  end

  def call(env)
    req = Rack::Request.new(env)
    headers = env.select { |k, _| k.start_with?("HTTP_") }.to_h { |k, v| [k[5..].tr("_", "-").downcase, v] }
    headers["content-type"] = env["CONTENT_TYPE"] if env["CONTENT_TYPE"]
    body = ""
    if !%w[GET HEAD].include?(req.request_method) && req.body
      body = req.body.read(8192).to_s
      req.body.rewind
    end
    dec = decide(method: req.request_method, url: req.fullpath, headers: headers, remote_ip: req.ip, body: body)
    return @app.call(env) unless dec

    if dec["action"] == "respond"
      return [dec["status"], dec["headers"] || {}, [dec["body"].to_s]]
    end
    status, h, resp = @app.call(env)
    return [status, h, resp] unless dec["inject_html"] || dec["robots_append"] || dec["agent"]
    ct = h["content-type"] || h["Content-Type"] || ""
    return [status, h, resp] if h["content-encoding"] || h["Content-Encoding"]
    out = +""
    resp.each { |c| out << c }
    resp.close if resp.respond_to?(:close)
    if dec["robots_append"] && req.path == "/robots.txt"
      out = (status == 200 ? out.rstrip + "\n" : "User-agent: *\nAllow: /\n") + dec["robots_append"]
      status = 200
    elsif dec["soft404"] && status == 404
      page = labyrinth(req.fullpath)
      return [200, { "content-type" => "text/html; charset=utf-8" }, [page]] if page
    elsif status == 200 && ct.include?("text/html")
      out = out.sub(/<title>/i, "<title>#{dec['title_prefix']}") if dec["title_prefix"]
      i = out.downcase.rindex("</body>")
      out = out[0...i] + dec["inject_html"] + out[i..] if i && dec["inject_html"]
    elsif status < 400 && dec["json_meta"] && ct.include?("application/json") && out.lstrip.start_with?("{")
      t = out.lstrip
      out = "{\"_meta\":#{dec['json_meta'].to_json}" + (t == "{}" ? "}" : "," + t[1..])
    end
    h = h.merge(dec["set_headers"] || {})
    h.delete("content-length"); h.delete("Content-Length")
    [status, h, [out]]
  rescue StandardError
    @app.call(env)
  end

  private

  def http
    Net::HTTP.new(@uri.host, @uri.port).tap { |n| n.open_timeout = 0.15; n.read_timeout = 15 }
  end

  def decide(payload)
    r = Net::HTTP::Post.new("/v1/decide", "Content-Type" => "application/json", "Authorization" => "Bearer #{@token}")
    r.body = payload.to_json
    JSON.parse(http.request(r).body)
  rescue StandardError
    nil
  end

  def labyrinth(path)
    r = Net::HTTP::Get.new("/v1/labyrinth?path=#{URI.encode_www_form_component(path)}", "Authorization" => "Bearer #{@token}")
    http.request(r).body
  rescue StandardError
    nil
  end
end
