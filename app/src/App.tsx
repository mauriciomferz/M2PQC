import { Routes, Route } from 'react-router'
import Home from './pages/Home'
import Toolkit from './pages/Toolkit'

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/toolkit" element={<Toolkit />} />
    </Routes>
  )
}
