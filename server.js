// server.js
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');
const multer = require('multer');
const { v2 as cloudinary } = require('cloudinary');
const streamifier = require('streamifier');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || '138d68d7426c07566e7a1b7b486eb3c1e7cc2c443be3733d7231b9eefe1dbf33';

// Middleware
app.use(cors());
app.use(express.json());

// Cloudinary Configuration
cloudinary.config({ 
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME || 'dzqoam7da',
  api_key: process.env.CLOUDINARY_API_KEY || '112875959146997',
  api_secret: process.env.CLOUDINARY_API_SECRET || 'm4LkjaQ1-FMcdelkB5uVOCiQd_c'
});

// MongoDB Connection
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/herbchain', {
  useNewUrlParser: true,
  useUnifiedTopology: true,
});

const db = mongoose.connection;
db.on('error', console.error.bind(console, 'MongoDB connection error:'));
db.once('open', () => {
  console.log('Connected to MongoDB');
});

// MongoDB Schemas
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['Farmer', 'Lab', 'Processor', 'Manufacturer', 'Consumer'], required: true },
  walletAddress: { type: String },
  createdAt: { type: Date, default: Date.now }
});

const harvestSchema = new mongoose.Schema({
  farmerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  herbType: { type: String, required: true },
  quantity: { type: Number, required: true },
  unit: { type: String, default: 'kg' },
  geoLocation: {
    latitude: { type: Number, required: true },
    longitude: { type: Number, required: true }
  },
  timestamp: { type: Date, default: Date.now },
  images: [{
    url: String,
    public_id: String
  }],
  harvestId: { type: String, unique: true },
  status: { type: String, enum: ['Pending', 'Verified', 'Rejected'], default: 'Pending' },
  tokenEarnings: { type: Number, default: 0 },
  aiValidation: {
    isValid: { type: Boolean, default: false },
    confidence: { type: Number, default: 0 },
    feedback: { type: String }
  }
});

// Generate unique harvest ID
harvestSchema.pre('save', async function(next) {
  if (!this.harvestId) {
    const count = await Harvest.countDocuments();
    this.harvestId = `H${(count + 1).toString().padStart(6, '0')}`;
  }
  next();
});

const User = mongoose.model('User', userSchema);
const Harvest = mongoose.model('Harvest', harvestSchema);

// Multer configuration for file uploads (in memory)
const storage = multer.memoryStorage();
const upload = multer({ 
  storage: storage,
  limits: { fileSize: 5 * 1024 * 1024 } // 5MB limit
});

// Function to upload image to Cloudinary
const uploadToCloudinary = (file) => {
  return new Promise((resolve, reject) => {
    const uploadStream = cloudinary.uploader.upload_stream(
      {
        folder: 'herbchain/harvests',
        resource_type: 'image'
      },
      (error, result) => {
        if (error) {
          reject(error);
        } else {
          resolve(result);
        }
      }
    );
    
    streamifier.createReadStream(file.buffer).pipe(uploadStream);
  });
};

// Middleware to authenticate token
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, async (err, decoded) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid token' });
    }
    
    try {
      const user = await User.findById(decoded.userId).select('-password');
      if (!user) {
        return res.status(403).json({ error: 'User not found' });
      }
      
      req.user = user;
      next();
    } catch (error) {
      res.status(500).json({ error: 'Server error' });
    }
  });
}

// Middleware to check role
function requireRole(roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }
    next();
  };
}

// Routes

// Signup endpoint
app.post('/api/signup', async (req, res) => {
  try {
    const { username, password, role, walletAddress } = req.body;

    // Validate input
    if (!username || !password || !role) {
      return res.status(400).json({ error: 'Username, password, and role are required' });
    }

    // Check if user exists
    const existingUser = await User.findOne({ username });
    if (existingUser) {
      return res.status(400).json({ error: 'Username already exists' });
    }

    // Hash password
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    // Create user
    const user = new User({
      username,
      password: hashedPassword,
      role,
      walletAddress
    });

    await user.save();

    // Generate token
    const token = jwt.sign({ userId: user._id }, JWT_SECRET, { expiresIn: '24h' });

    res.status(201).json({
      token,
      user: {
        id: user._id,
        username: user.username,
        role: user.role,
        walletAddress: user.walletAddress
      }
    });
  } catch (error) {
    console.error('Signup error:', error);
    res.status(500).json({ error: 'Server error during registration' });
  }
});

// Login endpoint
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    // Validate input
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    // Find user
    const user = await User.findOne({ username });
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Check password
    const isValidPassword = await bcrypt.compare(password, user.password);
    if (!isValidPassword) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Generate token
    const token = jwt.sign({ userId: user._id }, JWT_SECRET, { expiresIn: '24h' });

    res.json({
      token,
      user: {
        id: user._id,
        username: user.username,
        role: user.role,
        walletAddress: user.walletAddress
      }
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Server error during login' });
  }
});

// Get user profile
app.get('/api/profile', authenticateToken, async (req, res) => {
  res.json({
    user: {
      id: req.user._id,
      username: req.user.username,
      role: req.user.role,
      walletAddress: req.user.walletAddress,
      createdAt: req.user.createdAt
    }
  });
});

// Farmer endpoints

// Submit harvest data
app.post('/api/harvest', authenticateToken, requireRole(['Farmer']), upload.array('images', 5), async (req, res) => {
  try {
    const { herbType, quantity, unit, latitude, longitude } = req.body;
    
    // Validate input
    if (!herbType || !quantity || !latitude || !longitude) {
      return res.status(400).json({ error: 'Herb type, quantity, and location are required' });
    }

    // Upload images to Cloudinary
    const imageUploads = [];
    if (req.files && req.files.length > 0) {
      for (const file of req.files) {
        try {
          const result = await uploadToCloudinary(file);
          imageUploads.push({
            url: result.secure_url,
            public_id: result.public_id
          });
        } catch (uploadError) {
          console.error('Cloudinary upload error:', uploadError);
          return res.status(500).json({ error: 'Failed to upload images' });
        }
      }
    }

    // Create harvest record
    const harvest = new Harvest({
      farmerId: req.user._id,
      herbType,
      quantity: parseFloat(quantity),
      unit: unit || 'kg',
      geoLocation: {
        latitude: parseFloat(latitude),
        longitude: parseFloat(longitude)
      },
      images: imageUploads
    });

    await harvest.save();
    
    // Populate farmer details
    await harvest.populate('farmerId', 'username');

    res.status(201).json({
      message: 'Harvest submitted successfully',
      harvest: {
        id: harvest._id,
        harvestId: harvest.harvestId,
        herbType: harvest.herbType,
        quantity: harvest.quantity,
        unit: harvest.unit,
        geoLocation: harvest.geoLocation,
        timestamp: harvest.timestamp,
        images: harvest.images,
        status: harvest.status
      }
    });
  } catch (error) {
    console.error('Harvest submission error:', error);
    res.status(500).json({ error: 'Server error during harvest submission' });
  }
});

// Get farmer's harvests
app.get('/api/harvests', authenticateToken, requireRole(['Farmer']), async (req, res) => {
  try {
    const page = parseInt(req.query.page) || 1;
    const limit = parseInt(req.query.limit) || 10;
    const skip = (page - 1) * limit;

    const harvests = await Harvest.find({ farmerId: req.user._id })
      .sort({ timestamp: -1 })
      .skip(skip)
      .limit(limit);

    const total = await Harvest.countDocuments({ farmerId: req.user._id });

    res.json({
      harvests,
      pagination: {
        page,
        limit,
        total,
        pages: Math.ceil(total / limit)
      }
    });
  } catch (error) {
    console.error('Get harvests error:', error);
    res.status(500).json({ error: 'Server error fetching harvests' });
  }
});

// Get specific harvest
app.get('/api/harvest/:id', authenticateToken, async (req, res) => {
  try {
    const harvest = await Harvest.findById(req.params.id).populate('farmerId', 'username');
    
    if (!harvest) {
      return res.status(404).json({ error: 'Harvest not found' });
    }

    // Check if user has permission to view this harvest
    if (req.user.role !== 'Admin' && harvest.farmerId._id.toString() !== req.user._id.toString()) {
      return res.status(403).json({ error: 'Access denied' });
    }

    res.json({ harvest });
  } catch (error) {
    console.error('Get harvest error:', error);
    res.status(500).json({ error: 'Server error fetching harvest' });
  }
});

// Get farmer dashboard stats
app.get('/api/farmer/dashboard', authenticateToken, requireRole(['Farmer']), async (req, res) => {
  try {
    const totalHarvests = await Harvest.countDocuments({ farmerId: req.user._id });
    const pendingHarvests = await Harvest.countDocuments({ 
      farmerId: req.user._id, 
      status: 'Pending' 
    });
    const verifiedHarvests = await Harvest.countDocuments({ 
      farmerId: req.user._id, 
      status: 'Verified' 
    });
    
    const totalEarnings = await Harvest.aggregate([
      { $match: { farmerId: req.user._id, status: 'Verified' } },
      { $group: { _id: null, total: { $sum: '$tokenEarnings' } } }
    ]);

    const earnings = totalEarnings.length > 0 ? totalEarnings[0].total : 0;

    res.json({
      stats: {
        totalHarvests,
        pendingHarvests,
        verifiedHarvests,
        totalEarnings: earnings
      }
    });
  } catch (error) {
    console.error('Dashboard error:', error);
    res.status(500).json({ error: 'Server error fetching dashboard data' });
  }
});

// Get all herb types (for dropdown)
app.get('/api/herb-types', authenticateToken, async (req, res) => {
  try {
    // In a real app, this would come from a database
    const herbTypes = [
      'Ashwagandha',
      'Turmeric',
      'Ginger',
      'Holy Basil',
      'Aloe Vera',
      'Neem',
      'Amla',
      'Shatavari',
      'Brahmi',
      'Guggul'
    ];
    
    res.json({ herbTypes });
  } catch (error) {
    console.error('Herb types error:', error);
    res.status(500).json({ error: 'Server error fetching herb types' });
  }
});

// Delete harvest (with Cloudinary cleanup)
app.delete('/api/harvest/:id', authenticateToken, requireRole(['Farmer']), async (req, res) => {
  try {
    const harvest = await Harvest.findById(req.params.id);
    
    if (!harvest) {
      return res.status(404).json({ error: 'Harvest not found' });
    }

    // Check ownership
    if (harvest.farmerId.toString() !== req.user._id.toString()) {
      return res.status(403).json({ error: 'Access denied' });
    }

    // Delete images from Cloudinary
    if (harvest.images && harvest.images.length > 0) {
      for (const image of harvest.images) {
        try {
          await cloudinary.uploader.destroy(image.public_id);
        } catch (cloudinaryError) {
          console.error('Cloudinary delete error:', cloudinaryError);
        }
      }
    }

    // Delete harvest from database
    await Harvest.findByIdAndDelete(req.params.id);

    res.json({ message: 'Harvest deleted successfully' });
  } catch (error) {
    console.error('Delete harvest error:', error);
    res.status(500).json({ error: 'Server error deleting harvest' });
  }
});

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});