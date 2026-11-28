import { useState } from 'react';
import { ComposableMap, Geographies, Geography, Marker } from 'react-simple-maps';
import { Globe } from 'lucide-react';

const GEO_URL = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json';

function getMarkerColor(count, maxCount) {
  const ratio = maxCount > 0 ? count / maxCount : 0;
  if (ratio > 0.65) return '#ef4444';
  if (ratio > 0.35) return '#f59e0b';
  return '#00d4ff';
}

export default function GeoMap({ geoData = [] }) {
  const [hovered, setHovered] = useState(null);
  const maxCount = Math.max(...geoData.map((g) => g.count), 1);

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <div className="card-title">
            <Globe size={18} color="#00d4ff" />
            Attack Origins
          </div>
          <div className="card-subtitle">Geographic distribution of attacking IPs</div>
        </div>
      </div>

      <div className="geomap-container">
        <ComposableMap
          projection="geoMercator"
          projectionConfig={{ scale: 112, center: [10, 25] }}
          style={{ width: '100%', height: '100%' }}
        >
          <Geographies geography={GEO_URL}>
            {({ geographies }) =>
              geographies.map((geo) => (
                <Geography
                  key={geo.rsmKey}
                  geography={geo}
                  fill="#1a1a2e"
                  stroke="#2a2a4a"
                  strokeWidth={0.5}
                  style={{
                    default: { outline: 'none' },
                    hover: { fill: '#222645', outline: 'none' },
                    pressed: { outline: 'none' },
                  }}
                />
              ))
            }
          </Geographies>

          {geoData.map((item) => {
            const radius = Math.max(5, Math.min(18, 4 + (item.count / maxCount) * 14));
            const color = getMarkerColor(item.count, maxCount);
            return (
              <Marker
                key={`${item.country_code}-${item.latitude}-${item.longitude}`}
                coordinates={[item.longitude, item.latitude]}
                onMouseEnter={() => setHovered(item)}
                onMouseLeave={() => setHovered(null)}
              >
                <circle
                  r={radius}
                  fill={color}
                  fillOpacity={0.65}
                  stroke={color}
                  strokeWidth={1.5}
                  style={{ cursor: 'pointer' }}
                />
              </Marker>
            );
          })}
        </ComposableMap>

        {hovered && (
          <div className="geomap-tooltip">
            <strong>{hovered.country}</strong> ({hovered.country_code}):{' '}
            <span style={{ color: '#00d4ff', fontWeight: 600 }}>
              {hovered.count} threats
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
