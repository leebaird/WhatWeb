package output

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

type MongoConfig struct{ Host, Database, Collection, Username, Password string }
type Mongo struct {
	client     *mongo.Client
	collection *mongo.Collection
}

func NewMongo(ctx context.Context, config MongoConfig) (*Mongo, error) {
	if config.Database == "" || strings.ContainsAny(config.Database, "/\\. \"$\x00") {
		return nil, errors.New("invalid MongoDB database name")
	}
	if config.Collection == "" {
		config.Collection = "whatweb"
	}
	if strings.ContainsRune(config.Collection, 0) {
		return nil, errors.New("invalid MongoDB collection name")
	}
	if config.Host == "" {
		config.Host = "mongodb://127.0.0.1:27017"
	}
	if !strings.Contains(config.Host, "://") {
		config.Host = "mongodb://" + config.Host
	}
	settings := options.Client().ApplyURI(config.Host).SetConnectTimeout(15 * time.Second).SetServerSelectionTimeout(15 * time.Second).SetTimeout(30 * time.Second)
	if config.Username != "" {
		settings.SetAuth(options.Credential{Username: config.Username, Password: config.Password})
	}
	client, err := mongo.Connect(settings)
	if err != nil {
		return nil, errors.New("invalid MongoDB configuration")
	}
	if err := client.Ping(ctx, readpref.Primary()); err != nil {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = client.Disconnect(closeCtx)
		return nil, errors.New("cannot connect to MongoDB")
	}
	return &Mongo{client: client, collection: client.Database(config.Database).Collection(config.Collection)}, nil
}
func (m *Mongo) Write(ctx context.Context, record Record) error {
	document := bson.M{"target": record.Target, "http_status": record.HTTPStatus, "request_config": record.RequestConfig, "plugins": record.Plugins}
	_, err := m.collection.ReplaceOne(ctx, bson.M{"target": record.Target}, document, options.Replace().SetUpsert(true))
	if err != nil {
		return errors.New("MongoDB result write failed")
	}
	return nil
}
func (m *Mongo) Close(ctx context.Context) error { return m.client.Disconnect(ctx) }

type Elastic struct {
	endpoint *url.URL
	client   *http.Client
}

func NewElastic(host, index string) (*Elastic, error) {
	if host == "" {
		host = "http://127.0.0.1:9200"
	}
	if !strings.Contains(host, "://") {
		host = "http://" + host
	}
	u, err := url.Parse(host)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid Elasticsearch URL")
	}
	if index == "" {
		index = "whatweb"
	}
	if strings.ContainsAny(index, "/\\?#\x00") || index == "." || index == ".." {
		return nil, errors.New("invalid Elasticsearch index")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + index + "/whatwebresult"
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Elastic{endpoint: u, client: client}, nil
}
func (e *Elastic) Write(ctx context.Context, record Record) error {
	data, err := json.Marshal(map[string]any{"target": record.Target, "http_status": record.HTTPStatus, "date": time.Now().Format("2006-01-02T15:04:05"), "plugins": record.Plugins})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint.String(), bytes.NewReader(data))
	if err != nil {
		return errors.New("invalid Elasticsearch request")
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := e.client.Do(request)
	if err != nil {
		return errors.New("elasticsearch request failed")
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("elasticsearch returned HTTP %d", response.StatusCode)
	}
	return nil
}
func (e *Elastic) Close() { e.client.CloseIdleConnections() }
